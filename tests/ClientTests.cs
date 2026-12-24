using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Threading.Tasks;
using Xunit;

namespace com.attackforge.tests
{
    // The client always connects using TLS, so create a throwaway certificate for it to trust
    public sealed class CertificateFixture : IDisposable
    {
        public X509Certificate2 Certificate { get; }

        public string PemPath { get; } = Path.GetTempFileName();

        public CertificateFixture()
        {
            using RSA key = RSA.Create(2048);
            CertificateRequest request = new CertificateRequest("CN=localhost", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            SubjectAlternativeNameBuilder names = new SubjectAlternativeNameBuilder();
            names.AddDnsName("localhost");
            request.CertificateExtensions.Add(names.Build());

            Certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddHours(-1), DateTimeOffset.UtcNow.AddDays(1));
            File.WriteAllText(PemPath, new string(PemEncoding.Write("CERTIFICATE", Certificate.RawData)));
        }

        public void Dispose()
        {
            Certificate.Dispose();
            File.Delete(PemPath);
        }
    }

    // Runs the client as a child process against a local mock of the Events API.
    // The made-up events reach Notification(), so any integration code there runs on them.
    public sealed class ClientTests : IClassFixture<CertificateFixture>, IDisposable
    {
        private const string ApiKey = "test-key";
        private const string From = "2026-01-01T00:00:00.000Z";
        private const string EventTimestamp = "2026-01-02T03:04:05.678Z";

        // Ten minutes before the event, because an earlier one can be published after it
        private const string ReplayTimestamp = "2026-01-02T02:54:05.678Z";

        private readonly string directory = Path.Combine(Path.GetTempPath(), "ssapi-events-" + Guid.NewGuid());
        private readonly MockServer server;
        private readonly Dictionary<string, string> environment;
        private ClientProcess client;

        public ClientTests(CertificateFixture fixture)
        {
            // The client stores .replay_timestamp in its working directory
            Directory.CreateDirectory(directory);
            server = new MockServer(fixture.Certificate);

            environment = new Dictionary<string, string>
            {
                ["SSL_CERT_FILE"] = fixture.PemPath,
                ["HOSTNAME"] = "localhost",
                ["PORT"] = server.Port.ToString(),
                ["EVENTS"] = "vulnerability-created, vulnerability-updated",
                ["X_SSAPI_KEY"] = ApiKey,
                ["FROM"] = From
            };
        }

        // The client goes first: it writes to the directory and reconnects while it runs
        public void Dispose()
        {
            client?.Dispose();
            server.Dispose();
            Directory.Delete(directory, true);
        }

        [Theory]
        [InlineData("HOSTNAME")]
        [InlineData("EVENTS")]
        [InlineData("X_SSAPI_KEY")]
        public async Task ExitsWhenARequiredVariableIsMissing(string name)
        {
            environment.Remove(name);
            StartClient();

            Assert.Equal(1, await client.WaitForExit());
            Assert.Contains("Environment variable " + name + " is undefined", client.Output);
        }

        [Fact]
        public async Task ExitsWhenThereAreNoEventTypes()
        {
            environment["EVENTS"] = " , ";
            StartClient();

            Assert.Equal(1, await client.WaitForExit());
            Assert.Contains("Environment variable EVENTS has no event types", client.Output);
        }

        [Fact]
        public async Task SendsTheApiKeyAndSubscribesToTheEvents()
        {
            StartClient();
            (MockConnection connection, JsonElement subscription) = await AcceptSubscription();

            Assert.Equal("/api/ss/events", connection.Path);
            Assert.Equal(ApiKey, connection.Headers["X-SSAPI-KEY"]);

            Assert.Equal("2.0", subscription.GetProperty("jsonrpc").GetString());
            Assert.Equal("subscribe", subscription.GetProperty("method").GetString());
            Assert.Equal(new[] { "vulnerability-created", "vulnerability-updated" }, EventTypes(subscription));
            Assert.Equal(From, ReplayedFrom(subscription));

            await client.WaitForOutput("Subscribed to the following events:");
        }

        [Fact]
        public async Task ExitsWhenTheSubscriptionIsRefused()
        {
            StartClient();
            MockConnection connection = await NextConnection();
            string id = (await Receive(connection)).GetProperty("id").GetString();

            await connection.Send(new { jsonrpc = "2.0", id, error = new { code = -32000, message = "refused" } });

            Assert.Equal(1, await client.WaitForExit());
            Assert.Contains("Subscription request " + id + " failed", client.Output);
        }

        [Fact]
        public async Task ExitsWhenTheSubscriptionIsNotAnswered()
        {
            StartClient();
            string id = (await Receive(await NextConnection())).GetProperty("id").GetString();

            Assert.Equal(1, await client.WaitForExit());
            Assert.Contains("Subscription request " + id + " timed out", client.Output);
        }

        [Fact]
        public async Task AnswersAHeartbeat()
        {
            StartClient();
            (MockConnection connection, _) = await AcceptSubscription();

            await connection.Send(new { jsonrpc = "2.0", method = "heartbeat", id = "heartbeat-1" });
            JsonElement reply = await Receive(connection);

            Assert.Equal("2.0", reply.GetProperty("jsonrpc").GetString());
            Assert.Equal("heartbeat-1", reply.GetProperty("id").GetString());
            Assert.Matches(@"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{0,3}[+-]\d\d:\d\d$", reply.GetProperty("result").GetString());
        }

        // Relies on Notification() printing the event
        [Fact]
        public async Task DeliversAnEventToNotification()
        {
            StartClient();
            (MockConnection connection, _) = await AcceptSubscription();

            // Longer than the 1024 bytes that the client reads at a time
            string title = new string('x', 3000);
            await SendEvent(connection, new { vulnerability_id = "example", vulnerability_title = title });

            await client.WaitForOutput("method: vulnerability-created\n");
            await client.WaitForOutput("\"timestamp\": \"" + EventTimestamp + "\"");
            await client.WaitForOutput("\"vulnerability_id\": \"example\"");
            await client.WaitForOutput("\"vulnerability_title\": \"" + title + "\"");
        }

        [Fact]
        public async Task DeliversTheUserAndUnknownFieldsOfAnEvent()
        {
            StartClient();
            (MockConnection connection, _) = await AcceptSubscription();

            await connection.Send(new
            {
                jsonrpc = "2.0",
                method = "vulnerability-created",
                @params = new
                {
                    timestamp = EventTimestamp,
                    user = new { user_id = "example-user" },
                    data = new { vulnerability_id = "example" },
                    added_later = "example-field"
                }
            });

            await client.WaitForOutput("\"user\": {\n    \"user_id\": \"example-user\"\n  }");
            await client.WaitForOutput("\"added_later\": \"example-field\"");
        }

        // The client reads 1024 bytes at a time, which splits characters of 3 bytes
        [Fact]
        public async Task KeepsCharactersThatAreSplitAcrossReads()
        {
            StartClient();
            (MockConnection connection, _) = await AcceptSubscription();

            string title = new string('\u20ac', 1500);
            await connection.SendText(
                "{\"jsonrpc\":\"2.0\",\"method\":\"vulnerability-created\",\"params\":" +
                "{\"timestamp\":\"" + EventTimestamp + "\",\"data\":{\"vulnerability_title\":\"" + title + "\"}}}");

            // Notification() prints JSON, in which these characters are escaped
            await client.WaitForOutput("\"vulnerability_title\": " + JsonSerializer.Serialize(title));
        }

        [Fact]
        public async Task ContinuesAfterAMessageThatIsNotJson()
        {
            StartClient();
            (MockConnection connection, _) = await AcceptSubscription();

            await connection.SendText("not json");
            await client.WaitForOutput("JSON parse error - ignoring message");

            await connection.Send(new { jsonrpc = "2.0", method = "heartbeat", id = "heartbeat-1" });
            Assert.Equal("heartbeat-1", (await Receive(connection)).GetProperty("id").GetString());
        }

        // The client drops the connection when it reads no heartbeat for 31 seconds
        [Fact]
        public async Task AnswersHeartbeatsWhileAnEventIsHandledAndGoesOnWhenItFails()
        {
            string release = Path.Combine(directory, "release");
            UseStartupHook(StartupHook.ReleaseVariable, release);

            StartClient();
            (MockConnection connection, _) = await AcceptSubscription();
            await client.WaitForOutput("Subscribed to the following events:");

            await SendEvent(connection, new { vulnerability_id = StartupHook.SlowEvent });
            await SendEvent(connection, new { vulnerability_id = "next" });
            await client.WaitForOutput("params\n");

            await connection.Send(new { jsonrpc = "2.0", method = "heartbeat", id = "heartbeat-1" });
            Assert.Equal("heartbeat-1", (await Receive(connection)).GetProperty("id").GetString());
            Assert.DoesNotContain("Failed to handle event", client.Output);

            File.WriteAllText(release, "");
            await client.WaitForOutput("Failed to handle event - continuing with the next");
            await client.WaitForOutput("\"vulnerability_id\": \"next\"");
        }

        [Fact]
        public async Task ReplaysFromTheStoredTimestamp()
        {
            File.WriteAllText(Path.Combine(directory, ".replay_timestamp"), EventTimestamp);

            StartClient();
            (_, JsonElement subscription) = await AcceptSubscription();

            Assert.Equal(EventTimestamp, ReplayedFrom(subscription));
            Assert.Equal(new[] { "vulnerability-created", "vulnerability-updated" }, EventTypes(subscription));
        }

        [Fact]
        public async Task ReconnectsAndReplaysFromTheLastEvent()
        {
            StartClient();
            (MockConnection connection, _) = await AcceptSubscription();

            await SendEvent(connection, new { vulnerability_id = "example" });
            await WaitUntilHandled(connection);

            connection.Drop();
            (_, JsonElement subscription) = await AcceptSubscription();

            Assert.Equal(ReplayTimestamp, ReplayedFrom(subscription));
        }

        [Fact]
        public async Task ReplaysAnEventThatNotificationFailedToHandle()
        {
            StartClient();
            (MockConnection connection, _) = await AcceptSubscription();

            await SendUnprintableEvent(connection);
            await client.WaitForOutput("Failed to handle event");

            connection.Drop();
            (_, JsonElement subscription) = await AcceptSubscription();

            Assert.Equal(From, ReplayedFrom(subscription));
        }

        [Fact]
        public async Task ReplaysFromTheLastEventWhenItsTimestampCannotBeStored()
        {
            // A directory of that name can be neither read nor written as a file
            Directory.CreateDirectory(Path.Combine(directory, ".replay_timestamp"));

            StartClient();
            (MockConnection connection, _) = await AcceptSubscription();

            await SendEvent(connection, new { vulnerability_id = "example" });
            await WaitUntilHandled(connection);
            Assert.Contains("Failed to store replay timestamp", client.Output);

            connection.Drop();
            (_, JsonElement subscription) = await AcceptSubscription();

            Assert.Equal(ReplayTimestamp, ReplayedFrom(subscription));
        }

        [Theory]
        [InlineData(false)]
        [InlineData(true)]
        public async Task ReplaysAnEventPublishedLateAndSkipsThoseAlreadyHandled(bool restarts)
        {
            StartClient();
            (MockConnection connection, _) = await AcceptSubscription();
            await SendEvent(connection, new { vulnerability_id = "handled-1" });
            await SendEvent(connection, new { vulnerability_id = "handled-2" });
            await WaitUntilHandled(connection);

            if (restarts)
            {
                client.Dispose();
                StartClient();
            }
            else
            {
                connection.Drop();
            }

            (connection, JsonElement subscription) = await AcceptSubscription();
            string before = client.Output;

            const string late = "2026-01-02T03:04:04.000Z";
            Assert.True(string.CompareOrdinal(ReplayedFrom(subscription), late) < 0);

            await SendEvent(connection, new { vulnerability_id = "late" }, late);
            await SendEvent(connection, new { vulnerability_id = "handled-1" });
            await SendEvent(connection, new { vulnerability_id = "handled-2" });
            await SendEvent(connection, new { vulnerability_id = "same-time" });
            await client.WaitForOutput("\"vulnerability_id\": \"same-time\"");

            string after = client.Output.Substring(before.Length);
            Assert.Contains("\"vulnerability_id\": \"late\"", after);
            Assert.DoesNotContain("handled-", after);
        }

        // The server may not have been sending the other type, for as long as the user had no access to it
        [Theory]
        [InlineData(false)]
        [InlineData(true)]
        public async Task ReplaysEachEventTypeFromItsOwnLastEvent(bool restarts)
        {
            StartClient();
            (MockConnection connection, _) = await AcceptSubscription();
            await SendEvent(connection, new { vulnerability_id = "example" });
            await WaitUntilHandled(connection);

            if (restarts)
            {
                client.Dispose();
                environment.Remove("FROM");
                StartClient();
            }
            else
            {
                connection.Drop();
            }

            connection = await NextConnection();
            JsonElement created = await ConfirmSubscription(connection);
            JsonElement updated = await ConfirmSubscription(connection);

            Assert.Equal(new[] { "vulnerability-created" }, EventTypes(created));
            Assert.Equal(ReplayTimestamp, ReplayedFrom(created));
            Assert.Equal(new[] { "vulnerability-updated" }, EventTypes(updated));
            Assert.Equal(From, ReplayedFrom(updated));
        }

        [Fact]
        public async Task ReplaysAnAddedEventTypeFromTheEnvironment()
        {
            environment["EVENTS"] = "vulnerability-created";
            environment.Remove("FROM");
            StartClient();
            (MockConnection connection, _) = await AcceptSubscription();
            await SendEvent(connection, new { vulnerability_id = "example" });
            await WaitUntilHandled(connection);
            client.Dispose();

            environment["EVENTS"] = "vulnerability-updated,vulnerability-created";
            environment["FROM"] = From;
            StartClient();
            JsonElement updated = await ConfirmSubscription(await NextConnection());

            Assert.Equal(new[] { "vulnerability-updated" }, EventTypes(updated));
            Assert.Equal(From, ReplayedFrom(updated));
        }

        // The server does not send a type again by itself once access to it is restored
        [Fact]
        public async Task KeepsSubscribingWhileConnectedEvenWhenThatFails()
        {
            SetTime("resubscribeInterval", 1);

            StartClient();
            (MockConnection connection, _) = await AcceptSubscription();

            string id = (await Receive(connection)).GetProperty("id").GetString();
            await connection.Send(new { jsonrpc = "2.0", id, error = new { code = -32603, message = "Internal error" } });
            await client.WaitForOutput("Subscription request " + id + " failed - trying again later");

            JsonElement subscription = await ConfirmSubscription(connection);
            Assert.Equal("subscribe", subscription.GetProperty("method").GetString());
            Assert.Equal(new[] { "vulnerability-created", "vulnerability-updated" }, EventTypes(subscription));
        }

        // Events sent while the client is stopped would otherwise be lost
        [Fact]
        public async Task ReplaysFromTheFirstStartWhenTheFirstEventWasNotHandled()
        {
            environment.Remove("FROM");

            StartClient();
            (MockConnection connection, JsonElement first) = await AcceptSubscription();
            await SendUnprintableEvent(connection, DateTimeOffset.UtcNow.AddMinutes(1).ToString("O", CultureInfo.InvariantCulture));
            await client.WaitForOutput("Failed to handle event");
            client.Dispose();

            StartClient();
            (_, JsonElement second) = await AcceptSubscription();

            Assert.Matches(@"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$", ReplayedFrom(first));
            Assert.Equal(ReplayedFrom(first), ReplayedFrom(second));
        }

        [Theory]
        [InlineData(true)]
        [InlineData(false)]
        public async Task ReplaysFromTheLastEventAfterItsTimestampIsDeleted(bool fromIsSet)
        {
            if (!fromIsSet)
            {
                environment.Remove("FROM");
            }

            string stored = Path.Combine(directory, ".replay_timestamp");

            StartClient();
            (MockConnection connection, _) = await AcceptSubscription();
            await SendEvent(connection, new { vulnerability_id = "example" });

            await WaitUntilHandled(connection);
            File.Delete(stored);

            await SendUnprintableEvent(connection);
            await client.WaitForOutput("Failed to handle event");
            client.Dispose();

            StartClient();
            (_, JsonElement subscription) = await AcceptSubscription();

            // Without FROM, the client started after the event, so the replay starts just before it
            Assert.Equal(fromIsSet ? ReplayTimestamp : "2026-01-02T03:04:05.677Z", ReplayedFrom(subscription));
        }

        // The Thai calendar is 543 years ahead
        [Fact]
        public async Task SendsTheStartTimeInIsoFormatWhateverTheCulture()
        {
            environment.Remove("FROM");
            environment["LC_ALL"] = "th_TH.UTF-8";

            StartClient();
            (_, JsonElement subscription) = await AcceptSubscription();

            DateTimeOffset from = DateTimeOffset.Parse(ReplayedFrom(subscription), CultureInfo.InvariantCulture);
            Assert.InRange(from, DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow);
        }

        [Fact]
        public async Task UsesFromAfterAStartThatReceivedNoEvent()
        {
            environment.Remove("FROM");

            StartClient();
            await AcceptSubscription();
            await client.WaitForOutput("Subscribed to the following events:");
            client.Dispose();

            environment["FROM"] = From;
            StartClient();
            (_, JsonElement subscription) = await AcceptSubscription();

            Assert.Equal(From, ReplayedFrom(subscription));
        }

        [Fact]
        public async Task ConnectsAgainWhenTheHandshakeIsNotAnswered()
        {
            using TcpListener silent = new TcpListener(IPAddress.Loopback, 0);
            silent.Start();
            environment["PORT"] = ((IPEndPoint)silent.LocalEndpoint).Port.ToString();
            SetTime("connectTimeout", 1);

            StartClient();
            using TcpClient first = await client.WaitFor("a connection", cancel => silent.AcceptTcpClientAsync(cancel).AsTask());
            using TcpClient second = await client.WaitFor("a second connection", cancel => silent.AcceptTcpClientAsync(cancel).AsTask());
        }

        // Uses a small stack, so that it runs out soon if each reconnect adds to it
        [Fact]
        public async Task KeepsRunningAfterManyReconnects()
        {
            client = new ClientProcess(directory, environment, stackKilobytes: 256);

            for (int i = 0; i < 1000; i++)
            {
                (MockConnection connection, _) = await AcceptSubscription();

                // The client reconnects at once if the subscription was confirmed, which the answer shows
                await connection.Send(new { jsonrpc = "2.0", method = "heartbeat", id = "heartbeat-1" });
                await Receive(connection);
                connection.Drop();
            }
        }

        [Fact]
        public async Task KeepsRunningWhenTheConnectionDropsWhileSubscribing()
        {
            StartClient();
            MockConnection dropped = await NextConnection();
            await Receive(dropped);
            dropped.Drop();

            (MockConnection connection, _) = await AcceptSubscription();

            // Longer than the 5 seconds that the client waits for the reply
            await Task.Delay(6000, TestContext.Current.CancellationToken);

            await connection.Send(new { jsonrpc = "2.0", method = "heartbeat", id = "heartbeat-1" });
            Assert.Equal("heartbeat-1", (await Receive(connection)).GetProperty("id").GetString());
        }

        [Fact]
        public async Task WaitsBeforeReconnectingWhenTheSubscriptionWasNotAnswered()
        {
            StartClient();
            MockConnection dropped = await NextConnection();
            await Receive(dropped);

            Stopwatch elapsed = Stopwatch.StartNew();
            dropped.Drop();
            await NextConnection();

            Assert.InRange(elapsed.ElapsedMilliseconds, 900, 5000);
        }

        // Takes over 31 seconds, the time that the client waits for a heartbeat
        [Fact]
        public async Task ReconnectsWhenTheServerGoesSilent()
        {
            StartClient();
            await AcceptSubscription();

            // The server neither closes the connection nor answers when the client closes it
            await client.WaitFor("a second connection", server.NextConnection, TimeSpan.FromSeconds(45));

            Assert.Contains("No heartbeat received", client.Output);
        }

        // Takes over 31 seconds, as above
        [Fact]
        public async Task IgnoresTheHeartbeatTimeoutDuringAnOutage()
        {
            StartClient();
            await AcceptSubscription();
            await client.WaitForOutput("Subscribed to the following events:");

            // Drops the connection and refuses new ones
            server.Dispose();
            await Task.Delay(TimeSpan.FromSeconds(33), TestContext.Current.CancellationToken);

            Assert.Contains("failed", client.Output);
            Assert.DoesNotContain("No heartbeat received", client.Output);
        }

        // Shortens a time that the client waits, kept in a static field of that name
        private void SetTime(string field, int seconds)
        {
            UseStartupHook(StartupHook.TimePrefix + field, seconds.ToString());
        }

        private void UseStartupHook(string name, string value)
        {
            environment["DOTNET_STARTUP_HOOKS"] = typeof(StartupHook).Assembly.Location;
            environment[name] = value;
        }

        private void StartClient() => client = new ClientProcess(directory, environment);

        private Task<MockConnection> NextConnection() => client.WaitFor("a connection", server.NextConnection);

        private Task<JsonElement> Receive(MockConnection connection) => client.WaitFor("a message", connection.Receive);

        // Waits for the client to connect and subscribe, and confirms the subscriptions. Returns the first.
        private async Task<(MockConnection, JsonElement)> AcceptSubscription()
        {
            MockConnection connection = await NextConnection();
            JsonElement first = await ConfirmSubscription(connection);
            int confirmed = EventTypes(first).Count();

            while (confirmed < environment["EVENTS"].Split(',').Length)
            {
                confirmed += EventTypes(await ConfirmSubscription(connection)).Count();
            }

            return (connection, first);
        }

        private async Task<JsonElement> ConfirmSubscription(MockConnection connection)
        {
            JsonElement subscription = await Receive(connection);

            await connection.Send(new
            {
                jsonrpc = "2.0",
                id = subscription.GetProperty("id").GetString(),
                result = subscription.GetProperty("params").GetProperty("events")
            });

            return subscription;
        }

        private static IEnumerable<string> EventTypes(JsonElement subscription)
        {
            return subscription.GetProperty("params").GetProperty("events").EnumerateArray().Select(name => name.GetString());
        }

        private static Task SendEvent(MockConnection connection, object data, string timestamp = EventTimestamp)
        {
            return connection.Send(new
            {
                jsonrpc = "2.0",
                method = "vulnerability-created",
                @params = new { timestamp, data }
            });
        }

        // The client handles events in order, so the output of one more shows that those before it have been handled.
        // Without a timestamp, it does not move the replay position.
        private async Task WaitUntilHandled(MockConnection connection)
        {
            await SendEvent(connection, new { vulnerability_id = "last" }, null);
            await client.WaitForOutput("\"vulnerability_id\": \"last\"");
        }

        // Makes Notification() throw, as it prints the event: half of a surrogate pair cannot be printed
        private static Task SendUnprintableEvent(MockConnection connection, string timestamp = EventTimestamp)
        {
            return connection.SendText(
                "{\"jsonrpc\":\"2.0\",\"method\":\"vulnerability-created\",\"params\":" +
                "{\"timestamp\":\"" + timestamp + "\",\"data\":{\"vulnerability_title\":\"\\ud800\"}}}");
        }

        private static string ReplayedFrom(JsonElement subscription)
        {
            return subscription.GetProperty("params").GetProperty("from").GetString();
        }
    }
}
