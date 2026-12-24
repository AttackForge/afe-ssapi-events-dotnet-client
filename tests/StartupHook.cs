using System;
using System.Collections;
using System.Reflection;

// Runs in the client, before its Main(), when DOTNET_STARTUP_HOOKS names this assembly.
// .NET requires this name, and no namespace.
internal class StartupHook
{
    // Followed by the name of a static TimeSpan field of the client, with its new value in seconds
    public const string TimePrefix = "TEST_SECONDS_";

    public static void Initialize()
    {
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
}
