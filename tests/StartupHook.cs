using System;
using System.Collections;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

// Runs in the client, before its Main(), when DOTNET_STARTUP_HOOKS names this assembly.
// .NET requires this name, and no namespace.
internal class StartupHook
{
    // Followed by the name of a static field of the client, with its new value: a TimeSpan in seconds, or an int
    public const string FieldPrefix = "TEST_FIELD_";

    // The path of a file. Until it exists, printing an event that contains SlowEvent waits, and FailingEvent fails.
    // One that contains PacedEvent always takes a second.
    public const string ReleaseVariable = "TEST_RELEASE_EVENTS";
    public const string SlowEvent = "slow-event";
    public const string FailingEvent = "failing-event";
    public const string PacedEvent = "paced-event";

    private static PosixSignalRegistration fileSizeSignal;

    public static void Initialize()
    {
        // SIGXFSZ, which would otherwise stop the client when a test limits the size of files. The write then fails instead.
        fileSizeSignal = PosixSignalRegistration.Create((PosixSignal)25, context => context.Cancel = true);

        string release = Environment.GetEnvironmentVariable(ReleaseVariable);

        if (release != null)
        {
            Console.SetOut(new EventWriter(Console.Out, release));
        }

        Type program = Assembly.Load("afe-websocket-dotnet-client").GetType("com.attackforge.Program", true);

        foreach (DictionaryEntry variable in Environment.GetEnvironmentVariables())
        {
            string name = (string)variable.Key;

            if (name.StartsWith(FieldPrefix))
            {
                FieldInfo field = program.GetField(name.Substring(FieldPrefix.Length), BindingFlags.Static | BindingFlags.NonPublic)
                    ?? throw new MissingFieldException(name);

                int value = int.Parse((string)variable.Value);
                field.SetValue(null, field.FieldType == typeof(TimeSpan) ? TimeSpan.FromSeconds(value) : value);
            }
        }
    }

    private class EventWriter : TextWriter
    {
        private readonly TextWriter output;
        private readonly string release;

        public EventWriter(TextWriter output, string release)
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
                    // Console holds this lock while it writes. Lets the other threads of the client print in the meantime.
                    Monitor.Wait(Console.Out, 10);
                }
            }

            if (value != null && value.Contains(PacedEvent))
            {
                Monitor.Wait(Console.Out, 1000);
            }

            if (value != null && value.Contains(FailingEvent) && !File.Exists(release))
            {
                throw new IOException("Failed as the test asked");
            }

            output.WriteLine(value);
        }
    }
}
