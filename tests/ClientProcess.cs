using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Xunit.Sdk;

namespace com.attackforge.tests
{
    // The client, run as a child process
    public sealed class ClientProcess : IDisposable
    {
        private static readonly TimeSpan Limit = TimeSpan.FromSeconds(15);

        private readonly Process process;
        private readonly StringBuilder output = new StringBuilder();

        public ClientProcess(string directory, Dictionary<string, string> environment, int? stackKilobytes = null)
        {
            string dotnet = Environment.GetEnvironmentVariable("DOTNET_HOST_PATH") ?? "dotnet";

            // Only a shell can limit the stack of the main thread
            ProcessStartInfo start = new ProcessStartInfo(stackKilobytes == null ? dotnet : "/bin/sh")
            {
                WorkingDirectory = directory,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };

            if (stackKilobytes != null)
            {
                start.ArgumentList.Add("-c");
                start.ArgumentList.Add("ulimit -s " + stackKilobytes + " && exec \"$0\" \"$@\"");
                start.ArgumentList.Add(dotnet);
            }

            start.ArgumentList.Add("exec");
            start.ArgumentList.Add(typeof(JsonRpcResponse).Assembly.Location);

            // Not the environment of the shell, which can hold credentials for an integration
            start.Environment.Clear();

            foreach (KeyValuePair<string, string> variable in environment)
            {
                start.Environment[variable.Key] = variable.Value;
            }

            process = new Process { StartInfo = start };
            process.OutputDataReceived += (_, line) => Append(line.Data);
            process.ErrorDataReceived += (_, line) => Append(line.Data);
            process.Start();
            process.BeginOutputReadLine();
            process.BeginErrorReadLine();
        }

        public int Id => process.Id;

        public string Output
        {
            get
            {
                lock (output)
                {
                    return output.ToString();
                }
            }
        }

        public async Task<int> WaitForExit()
        {
            using CancellationTokenSource limit = new CancellationTokenSource(Limit);

            try
            {
                await process.WaitForExitAsync(limit.Token);
            }
            catch (OperationCanceledException)
            {
                throw Failure("The client did not exit");
            }

            return process.ExitCode;
        }

        public Task WaitForOutput(string text) => WaitFor("the output \"" + text + "\"", async cancel =>
        {
            while (!Output.Contains(text))
            {
                await Task.Delay(10, cancel);
            }

            return true;
        });

        // Fails, with the output of the client, if it exits or the time runs out first
        public async Task<T> WaitFor<T>(string what, Func<CancellationToken, Task<T>> action, TimeSpan? limit = null)
        {
            using CancellationTokenSource stop = new CancellationTokenSource();
            Task<T> task = action(stop.Token);
            Task exited = process.WaitForExitAsync(stop.Token);

            try
            {
                Task first = await Task.WhenAny(task, exited, Task.Delay(limit ?? Limit, stop.Token));

                if (first == task)
                {
                    return await task;
                }

                throw Failure(first == exited
                    ? "The client exited with code " + process.ExitCode + " before " + what
                    : "Timed out waiting for " + what);
            }
            finally
            {
                stop.Cancel();
            }
        }

        public void Dispose()
        {
            if (!process.HasExited)
            {
                process.Kill();
            }

            process.WaitForExit();
            process.Dispose();
        }

        private void Append(string line)
        {
            if (line != null)
            {
                lock (output)
                {
                    output.Append(line).Append('\n');
                }
            }
        }

        private XunitException Failure(string reason) => new XunitException(reason + ". Output of the client:\n" + Output);
    }
}
