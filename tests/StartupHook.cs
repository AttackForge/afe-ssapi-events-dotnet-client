using System;
using System.Collections;
using System.IO;
using System.Reflection;
using System.Text;
using System.Threading;

// Runs in the client, before its Main(), when DOTNET_STARTUP_HOOKS names this assembly.
// .NET requires this name, and no namespace.
internal class StartupHook
{
    // Followed by the name of a static TimeSpan field of the client, with its new value in seconds
    public const string TimePrefix = "TEST_SECONDS_";

    // The path of a file. Printing an event that contains SlowEvent waits until it exists, and then fails.
    public const string ReleaseVariable = "TEST_RELEASE_SLOW_EVENT";
    public const string SlowEvent = "slow-event";

    public static void Initialize()
    {
        string release = Environment.GetEnvironmentVariable(ReleaseVariable);

        if (release != null)
        {
            Console.SetOut(new SlowWriter(Console.Out, release));
        }

        Type program = Assembly.Load("afe-websocket-dotnet-client").GetType("com.attackforge.Program", true);

        foreach (DictionaryEntry variable in Environment.GetEnvironmentVariables())
        {
            string name = (string)variable.Key;

            if (name.StartsWith(TimePrefix))
            {
                FieldInfo field = program.GetField(name.Substring(TimePrefix.Length), BindingFlags.Static | BindingFlags.NonPublic)
                    ?? throw new MissingFieldException(name);

                field.SetValue(null, TimeSpan.FromSeconds(int.Parse((string)variable.Value)));
            }
        }
    }

    private class SlowWriter : TextWriter
    {
        private readonly TextWriter output;
        private readonly string release;

        public SlowWriter(TextWriter output, string release)
        {
            this.output = output;
            this.release = release;
        }

        public override Encoding Encoding => output.Encoding;

        public override void Write(char value) => output.Write(value);

        public override void WriteLine(string value)
        {
            if (value != null && value.Contains(SlowEvent))
            {
                while (!File.Exists(release))
                {
                    Thread.Sleep(10);
                }

                throw new IOException("Failed after a while");
            }

            output.WriteLine(value);
        }
    }
}
