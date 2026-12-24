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

        // Set by a test that already waits for the next connection
        private Task<MockConnection> accepted;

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
        public async Task AcceptsASubscriptionWhoseErrorIsNull()
        {
            StartClient();
            MockConnection connection = await NextConnection();
            string id = (await Receive(connection)).GetProperty("id").GetString();

            await connection.Send(new { jsonrpc = "2.0", id, result = new[] { "vulnerability-created" }, error = (object)null });

            await client.WaitForOutput("Subscribed to the following events: [\"vulnerability-created\"]");
        }

        [Fact]
        public async Task ExitsWhenTheSubscriptionIsRefusedBecauseTheRequestIsWrong()
        {
            StartClient();
            MockConnection connection = await NextConnection();
            string id = (await Receive(connection)).GetProperty("id").GetString();

            await Refuse(connection, id, -32602);

            Assert.Equal(1, await client.WaitForExit());
            Assert.Contains("Subscription request " + id + " failed", client.Output);
        }

        [Fact]
        public async Task ExitsWhenTheConnectionDropsRightAfterTheRequestIsRefusedAsWrong()
        {
            string release = HoldEvents();
            StartClient();
            MockConnection connection = await NextConnection();
            string id = (await Receive(connection)).GetProperty("id").GetString();

            // The client prints the message, which takes until it is released, so the connection drops before it can exit
            await Refuse(connection, id, -32602, StartupHook.SlowEvent);
            await client.WaitForOutput("Subscription request " + id + " failed");
            connection.Drop();
            await AssertNoConnectionUntilReleased(release);

            Assert.Equal(1, await client.WaitForExit());
        }

        // An exit in the meantime would cut Notification() short
        [Theory]
        [InlineData(false)]
        [InlineData(true)]
        public async Task ExitsAfterTheReceivedEventsWhenOneOfTheRequestsIsWrong(bool refusedForNowFirst)
        {
            Store("2026-01-01T00:00:00.000Z vulnerability-created", "2026-01-01T01:00:00.000Z vulnerability-updated");
            string release = HoldEvents();
            StartClient();
            MockConnection connection = await NextConnection();
            await ConfirmSubscription(connection);
            string id = (await Receive(connection)).GetProperty("id").GetString();
            await SendEvent(connection, new { vulnerability_id = StartupHook.SlowEvent });

            if (refusedForNowFirst)
            {
                await Refuse(connection, id, -32001);
                await client.WaitForOutput("params\n");
                id = (await Receive(connection)).GetProperty("id").GetString();
            }

            await Refuse(connection, id, -32602);
            await client.WaitForOutput("The request is wrong");
            await Task.Delay(500, TestContext.Current.CancellationToken);
            File.WriteAllText(release, "");

            Assert.Equal(1, await client.WaitForExit());
            Assert.Equal(1, TimesHandled(StartupHook.SlowEvent));
            Assert.Contains(ReplayTimestamp + " vulnerability-created", File.ReadAllText(StoredPath));
        }

        // The connection stays open, so nothing else would show that there is no subscription
        [Fact]
        public async Task SubscribesAgainOnTheSameConnectionWhenRefusedWaitingLongerEachTime()
        {
            StartClient();
            MockConnection connection = await NextConnection();
            JsonElement first = await Receive(connection);

            Stopwatch elapsed = Stopwatch.StartNew();
            await Refuse(connection, first.GetProperty("id").GetString(), -32001);
            JsonElement second = await Receive(connection);
            AssertWaited(1, elapsed);

            elapsed.Restart();
            await Refuse(connection, second.GetProperty("id").GetString(), -32603);
            JsonElement third = await ConfirmSubscription(connection);
            AssertWaited(2, elapsed);

            foreach (JsonElement again in new[] { second, third })
            {
                Assert.Equal(first.GetProperty("params").GetRawText(), again.GetProperty("params").GetRawText());
            }

            await SendEvent(connection, new { vulnerability_id = "example" });
            await client.WaitForOutput("\"vulnerability_id\": \"example\"");
        }

        [Fact]
        public async Task HandlesEventsOnlyOnceEverySubscriptionIsAnswered()
        {
            Store("2026-01-01T00:00:00.000Z vulnerability-created", "2026-01-01T01:00:00.000Z vulnerability-updated");
            StartClient();
            MockConnection connection = await NextConnection();

            await ConfirmSubscription(connection);
            JsonElement second = await Receive(connection);
            await SendEvent(connection, new { vulnerability_id = "example" });
            await Task.Delay(1000, TestContext.Current.CancellationToken);
            Assert.Equal(0, TimesHandled("example"));

            // A refusal is an answer too, so the events of the type that was accepted do not wait for the other
            await Refuse(connection, second.GetProperty("id").GetString(), -32000);
            await client.WaitForOutput("\"vulnerability_id\": \"example\"");

            // Nor when it is refused again
            await Refuse(connection, (await Receive(connection)).GetProperty("id").GetString(), -32000);
            await SendEvent(connection, new { vulnerability_id = "another" });
            await client.WaitForOutput("\"vulnerability_id\": \"another\"");
        }

        // The answer waits behind the events that the server sent before it
        [Theory]
        [InlineData(false)]
        [InlineData(true)]
        public async Task WaitsLongerForAnAnswerBehindEventsThatAreSlowToArriveOrToHandle(bool handledSlowly)
        {
            string release = HoldEvents();
            SetField("subscribeTimeout", 2);
            SetField("maxWaitingEvents", 1);
            StartClient();
            MockConnection connection = await NextConnection();
            await Refuse(connection, (await Receive(connection)).GetProperty("id").GetString(), -32001);
            JsonElement again = await Receive(connection);

            if (handledSlowly)
            {
                await SendEvent(connection, new { vulnerability_id = StartupHook.SlowEvent });
                await client.WaitForOutput("params\n");
                await SendWaitingEvents(connection);
            }
            else
            {
                await connection.SendSlowly(Event(new { vulnerability_id = "large", text = new string('x', 400_000) }), 10, TimeSpan.FromMilliseconds(500));
            }

            await connection.Send(new { jsonrpc = "2.0", id = again.GetProperty("id").GetString(), result = EventTypes(again) });

            if (handledSlowly)
            {
                await Task.Delay(5000, TestContext.Current.CancellationToken);
                File.WriteAllText(release, "");
            }

            await client.WaitForOutput("Subscribed to the following events:");
            await WaitUntilHandled(connection);
            Assert.DoesNotContain("timed out", client.Output);
        }

        [Fact]
        public async Task WaitsLongerForAnAnswerWhenItWasNotReadingForPartOfTheTime()
        {
            string release = HoldEvents();
            SetField("subscribeTimeout", 3);
            SetField("maxWaitingEvents", 1);
            StartClient();
            MockConnection connection = await NextConnection();
            await Refuse(connection, (await Receive(connection)).GetProperty("id").GetString(), -32001);
            JsonElement again = await Receive(connection);

            await SendEvent(connection, new { vulnerability_id = StartupHook.SlowEvent });
            await SendWaitingEvents(connection);
            await Task.Delay(1500, TestContext.Current.CancellationToken);
            File.WriteAllText(release, "");
            await client.WaitForOutput("\"vulnerability_id\": \"waiting-2\"");

            // The first timeout ends in the meantime, when the client is reading again
            await Task.Delay(2500, TestContext.Current.CancellationToken);
            await connection.Send(new { jsonrpc = "2.0", id = again.GetProperty("id").GetString(), result = EventTypes(again) });
            await client.WaitForOutput("Subscribed to the following events:");
            Assert.DoesNotContain("timed out", client.Output);
        }

        // No event is handled until every request is answered, so the events would pile up
        [Theory]
        [InlineData("maxSubscribeWait", 3, 20_000)]
        [InlineData("maxWaitingEvents", 2, 20_000)]
        [InlineData("subscribeTimeout", 1, 2000)]
        public async Task ReconnectsWhenARequestIsNotAnsweredWhileEventsKeepArriving(string field, int value, int size)
        {
            Store("2026-01-01T00:00:00.000Z vulnerability-created", "2026-01-01T01:00:00.000Z vulnerability-updated");
            SetField("subscribeTimeout", 1);
            SetField(field, value);
            StartClient();
            MockConnection connection = await NextConnection();
            await ConfirmSubscription(connection);
            string id = (await Receive(connection)).GetProperty("id").GetString();

            await client.WaitFor("the timeout", async cancel =>
            {
                while (!client.Output.Contains("Subscription request " + id + " timed out"))
                {
                    try
                    {
                        await SendEvent(connection, new { vulnerability_id = "example", text = new string('x', size) });
                    }
                    catch (IOException)
                    {
                        // The client has dropped the connection
                    }

                    await Task.Delay(200, cancel);
                }

                return true;
            });

            await AcceptSubscriptions();
        }

        [Fact]
        public async Task ReconnectsWhenTheSubscriptionIsNotAnsweredWaitingLongerEachTime()
        {
            SetField("subscribeTimeout", 1);
            StartClient();
            string id = (await Receive(await NextConnection())).GetProperty("id").GetString();

            // The timeout, and then 1 second after the first failure and 2 after the second
            Stopwatch elapsed = Stopwatch.StartNew();
            await Receive(await NextConnection());
            AssertWaited(2, elapsed);
            Assert.Contains("Subscription request " + id + " timed out", client.Output);

            elapsed.Restart();
            await AcceptSubscription();
            AssertWaited(3, elapsed);
        }

        [Fact]
        public async Task ExitsWhenTheConnectionIsForbidden()
        {
            server.RefuseNext("403 Forbidden");
            StartClient();

            Assert.Equal(1, await client.WaitForExit());
            Assert.Contains("The server refused the connection with status 403", client.Output);
        }

        [Fact]
        public async Task ExitsAfterTheReceivedEventsWhenTheServerClosesTheConnectionForGood()
        {
            string release = HoldEvents();
            StartClient();
            (MockConnection connection, _) = await AcceptSubscription();

            await SendEvent(connection, new { vulnerability_id = StartupHook.SlowEvent });
            await SendEvent(connection, new { vulnerability_id = "next" });
            await connection.Close(1008, "The API key is not valid");
            await client.WaitForOutput("Waiting for Notification() to finish");
            File.WriteAllText(release, "");

            Assert.Equal(1, await client.WaitForExit());
            Assert.Equal(1, TimesHandled(StartupHook.SlowEvent));
            Assert.Equal(1, TimesHandled("next"));
            Assert.Contains("The server closed the connection: The API key is not valid", client.Output);
        }

        [Fact]
        public async Task WaitsLongerWhenTheApiKeyIsNotAccepted()
        {
            SetField("unauthorizedDelay", 4);
            server.RefuseNext("401 Unauthorized");
            StartClient();
            await client.WaitFor("a refusal", server.NextRefusal);

            Stopwatch elapsed = Stopwatch.StartNew();
            await AcceptSubscription();
            AssertWaited(4, elapsed);
            Assert.Contains("Check X_SSAPI_KEY", client.Output);
        }

        [Fact]
        public async Task WaitsLongerAfterEachFailureToConnectUntilAConnectionWorks()
        {
            server.RefuseNext("503 Service Unavailable");
            server.RefuseNext("503 Service Unavailable");
            StartClient();
            await client.WaitFor("a refusal", server.NextRefusal);

            Stopwatch elapsed = Stopwatch.StartNew();
            await client.WaitFor("a second refusal", server.NextRefusal);
            AssertWaited(1, elapsed);

            elapsed.Restart();
            (MockConnection connection, _) = await AcceptSubscription();
            AssertWaited(2, elapsed);
            await client.WaitForOutput("Subscribed to the following events:");

            elapsed.Restart();
            connection.Drop();
            await AcceptSubscription();
            AssertWaited(1, elapsed);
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

        // As when the server cuts off text in the middle of an emoji. .NET can neither read nor print half of a surrogate pair.
        [Fact]
        public async Task ReplacesHalfOfASurrogatePairInAnEvent()
        {
            StartClient();
            (MockConnection connection, _) = await AcceptSubscription();

            await connection.SendText(
                "{\"jsonrpc\":\"2.0\",\"method\":\"vulnerability-created\",\"params\":{\"timestamp\":\"" + EventTimestamp + "\",\"data\":{" +
                @"""high"":""a\uD83D"",""low"":""\ude00b"",""twice"":""\ud83d\ud83d\ude00"",""escaped"":""\\ud83d""}}}");

            // Notification() prints JSON, in which these characters are escaped
            await client.WaitForOutput(@"""high"": ""a\uFFFD""");
            await client.WaitForOutput(@"""low"": ""\uFFFDb""");
            await client.WaitForOutput(@"""twice"": ""\uFFFD\uD83D\uDE00""");
            await client.WaitForOutput(@"""escaped"": ""\\ud83d""");
        }

        // Replaying it would give the same result, and hold back the later events for good
        [Fact]
        public async Task SkipsAnEventThatCannotBeRead()
        {
            StartClient();
            (MockConnection connection, _) = await AcceptSubscription();

            await SendUnreadableEvent(connection);
            await SendEvent(connection, new { vulnerability_id = "example" });

            await client.WaitForOutput("\"vulnerability_id\": \"example\"");
            Assert.Contains("Failed to read event - skipping it", client.Output);
            Assert.Equal(0, TimesHandled("unreadable"));
        }

        // The client drops the connection when it reads no heartbeat for 31 seconds
        [Fact]
        public async Task AnswersHeartbeatsWhileAnEventIsHandled()
        {
            string release = HoldEvents();
            StartClient();
            (MockConnection connection, _) = await AcceptSubscription();

            await SendEvent(connection, new { vulnerability_id = StartupHook.SlowEvent });
            await client.WaitForOutput("params\n");
            await WaitForHeartbeatAnswer(connection);
            Assert.Equal(0, TimesHandled(StartupHook.SlowEvent));

            File.WriteAllText(release, "");
            await WaitUntilHandled(connection);
            Assert.Equal(1, TimesHandled(StartupHook.SlowEvent));
        }

        [Fact]
        public async Task StopsReadingWhileTooManyEventsWait()
        {
            string release = HoldEvents();
            SetField("maxWaitingEvents", 2);
            StartClient();
            (MockConnection connection, _) = await AcceptSubscription();

            await SendEvent(connection, new { vulnerability_id = StartupHook.SlowEvent });
            await client.WaitForOutput("params\n");
            await SendWaitingEvents(connection);

            Task answered = WaitForHeartbeatAnswer(connection);
            await Task.Delay(1500, TestContext.Current.CancellationToken);
            Assert.False(answered.IsCompleted);

            File.WriteAllText(release, "");
            await answered;
            await WaitUntilHandled(connection);

            foreach (string id in new[] { StartupHook.SlowEvent, "waiting-1", "waiting-2" })
            {
                Assert.Equal(1, TimesHandled(id));
            }
        }

        [Fact]
        public async Task ReplaysTheEventsNotReadWhenTooManyWaitUntilTheHeartbeatTimeout()
        {
            string release = HoldEvents();
            SetField("maxWaitingEvents", 1);
            SetField("heartbeatTimeout", 2);
            StartClient();
            (MockConnection connection, _) = await AcceptSubscription();

            await SendEvent(connection, new { vulnerability_id = StartupHook.SlowEvent });
            await client.WaitForOutput("params\n");
            await SendWaitingEvents(connection);
            await client.WaitForOutput("Too many events are waiting");
            await AssertNoConnectionUntilReleased(release);

            // The second waiting event was not read, so the position is that of the first
            (connection, JsonElement subscription) = await AcceptSubscription();
            Assert.Equal("2026-01-02T03:50:00.000Z", ReplayedFrom(subscription));
            Assert.Equal(0, TimesHandled("waiting-2"));

            await SendWaitingEvents(connection);
            await WaitUntilHandled(connection);

            foreach (string id in new[] { StartupHook.SlowEvent, "waiting-1", "waiting-2" })
            {
                Assert.Equal(1, TimesHandled(id));
            }
        }

        // More events than the limit can arrive before the last answer
        [Fact]
        public async Task StaysConnectedWhileItHandlesFarMoreEventsThanTheLimit()
        {
            Store("2026-01-01T00:00:00.000Z vulnerability-created", "2026-01-01T01:00:00.000Z vulnerability-updated");
            HoldEvents();
            SetField("maxWaitingEvents", 1);
            SetField("heartbeatTimeout", 2);
            StartClient();
            MockConnection connection = await NextConnection();
            await ConfirmSubscription(connection);

            for (int i = 0; i < 6; i++)
            {
                await SendEvent(connection, new { vulnerability_id = StartupHook.PacedEvent + "-" + i });
            }

            await ConfirmSubscription(connection);
            await WaitUntilHandled(connection);

            Assert.All(Enumerable.Range(0, 6), i => Assert.Equal(1, TimesHandled(StartupHook.PacedEvent + "-" + i)));
            Assert.DoesNotContain("Too many events are waiting", client.Output);
        }

        // No event is handled until then, so the client would never read the answer
        [Fact]
        public async Task DoesNotLimitTheWaitingEventsBeforeTheSubscriptionIsAnswered()
        {
            SetField("maxWaitingEvents", 1);
            StartClient();
            MockConnection connection = await NextConnection();

            await SendWaitingEvents(connection);
            await ConfirmSubscription(connection);
            await WaitUntilHandled(connection);

            Assert.Equal(1, TimesHandled("waiting-1"));
            Assert.Equal(1, TimesHandled("waiting-2"));
        }

        // They decide where the replay starts
        [Fact]
        public async Task HandlesTheEventsThatWaitBeforeItReconnectsAndOnlyOnce()
        {
            string release = HoldEvents();
            StartClient();
            (MockConnection connection, _) = await AcceptSubscription();

            await SendEvent(connection, new { vulnerability_id = StartupHook.SlowEvent });
            await SendWaitingEvents(connection);
            await WaitForHeartbeatAnswer(connection);

            connection.Drop();
            await AssertNoConnectionUntilReleased(release);

            (connection, JsonElement subscription) = await AcceptSubscription();
            Assert.Equal("2026-01-02T04:50:00.000Z", ReplayedFrom(subscription));

            await SendWaitingEvents(connection);
            await WaitUntilHandled(connection);

            foreach (string id in new[] { StartupHook.SlowEvent, "waiting-1", "waiting-2" })
            {
                Assert.Equal(1, TimesHandled(id));
            }
        }

        [Fact]
        public async Task ReconnectsAtAnIntervalOnlyOnceNoEventIsWaiting()
        {
            string release = HoldEvents();
            SetField("reconnectInterval", 2);
            StartClient();
            (MockConnection connection, _) = await AcceptSubscription();

            await SendEvent(connection, new { vulnerability_id = StartupHook.SlowEvent });
            await SendWaitingEvents(connection);
            await client.WaitForOutput("Waiting for Notification() to finish");
            await AssertNoConnectionUntilReleased(release);

            await AcceptSubscription();
            Assert.Equal(1, TimesHandled("waiting-2"));
        }

        // An earlier version stored only one timestamp, for every event type
        [Fact]
        public async Task ReplaysFromTheStoredTimestamp()
        {
            Store(EventTimestamp);

            StartClient();
            (_, JsonElement subscription) = await AcceptSubscription();

            Assert.Equal(EventTimestamp, ReplayedFrom(subscription));
            Assert.Equal(new[] { "vulnerability-created", "vulnerability-updated" }, EventTypes(subscription));
        }

        [Theory]
        [InlineData("")]
        [InlineData("not a time")]
        [InlineData("yesterday vulnerability-created")]
        public async Task UsesFromWhenTheStoredContentIsNotValid(string content)
        {
            Store(content);
            StartClient();
            (_, JsonElement subscription) = await AcceptSubscription();

            Assert.Equal(From, ReplayedFrom(subscription));
            Assert.Equal(new[] { "vulnerability-created", "vulnerability-updated" }, EventTypes(subscription));
            Assert.Contains("Invalid timestamp stored", client.Output);
        }

        // A handled event shows that the position is right, and that the clock of the client is behind
        [Theory]
        [InlineData(false, false)]
        [InlineData(false, true)]
        [InlineData(true, false)]
        public async Task LimitsAStoredPositionToThePresentTimeUnlessAnEventWasHandled(bool handled, bool shared)
        {
            environment["EVENTS"] = "vulnerability-created";
            string position = Timestamp(DateTimeOffset.UtcNow.AddHours(1));
            List<string> lines = new List<string> { shared ? position : position + " vulnerability-created" };

            if (handled)
            {
                lines.Add(Timestamp(DateTimeOffset.UtcNow.AddMinutes(70)) + " hash vulnerability-created");
            }

            Store(lines.ToArray());
            StartClient();
            (_, JsonElement subscription) = await AcceptSubscription();

            if (handled)
            {
                Assert.Equal(position, ReplayedFrom(subscription));
            }
            else
            {
                Assert.InRange(DateTimeOffset.Parse(ReplayedFrom(subscription)), DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow);
            }
        }

        [Fact]
        public async Task ReadsFromWithoutATimeZoneAsUtc()
        {
            environment["FROM"] = From.TrimEnd('Z');
            environment["TZ"] = "Asia/Tokyo";
            StartClient();
            (_, JsonElement subscription) = await AcceptSubscription();

            Assert.Equal(From, ReplayedFrom(subscription));
        }

        // Events until then would otherwise be missed
        [Fact]
        public async Task LimitsFromToThePresentTime()
        {
            environment["FROM"] = Timestamp(DateTimeOffset.UtcNow.AddHours(1));
            StartClient();
            (_, JsonElement subscription) = await AcceptSubscription();

            Assert.InRange(DateTimeOffset.Parse(ReplayedFrom(subscription)), DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow);
        }

        [Fact]
        public async Task ExitsWhenFromCannotBeRead()
        {
            environment["FROM"] = "yesterday";
            StartClient();

            Assert.Equal(1, await client.WaitForExit());
            Assert.Contains("Environment variable FROM is not a valid ISO 8601 timestamp: yesterday", client.Output);
        }

        [Fact]
        public async Task KeepsThePositionWhenAnEarlierEventIsHandled()
        {
            StartClient();
            (MockConnection connection, _) = await AcceptSubscription();
            await SendEvent(connection, new { vulnerability_id = "example" });
            await SendEvent(connection, new { vulnerability_id = "earlier" }, "2026-01-02T02:34:05.678Z");
            await WaitUntilHandled(connection);

            connection.Drop();
            Assert.Equal(ReplayTimestamp, ReplayedFrom((await AcceptSubscription()).Item2));
        }

        // The clock of the client can be ahead, and others before the first event can still arrive
        [Theory]
        [InlineData(null, EventTimestamp, ReplayTimestamp)]
        [InlineData(null, "1970-01-01T00:05:00.000Z", "1970-01-01T00:00:00.000Z")]
        [InlineData("2026-01-02T03:00:00.000Z", EventTimestamp, "2026-01-02T03:00:00.000Z")]
        [InlineData(EventTimestamp, "2026-01-02T03:04:05.578Z", "2026-01-02T03:04:05.577Z")]
        public async Task MovesTheStartToBeforeTheFirstEvent(string from, string timestamp, string expected)
        {
            environment["EVENTS"] = "vulnerability-created";
            environment.Remove("FROM");

            if (from != null)
            {
                environment["FROM"] = from;
            }

            StartClient();
            (MockConnection connection, _) = await AcceptSubscription();
            await SendEvent(connection, new { vulnerability_id = "example" }, timestamp);
            await WaitUntilHandled(connection);

            connection.Drop();
            Assert.Equal(expected, ReplayedFrom((await AcceptSubscription()).Item2));
        }

        // One event with a wrong time would otherwise lose the later ones
        [Fact]
        public async Task DoesNotMoveThePositionPastThePresentTime()
        {
            StartClient();
            (MockConnection connection, _) = await AcceptSubscription();
            await SendEvent(connection, new { vulnerability_id = "ahead" }, Timestamp(DateTimeOffset.UtcNow.AddDays(1)));
            await SendEvent(connection, new { vulnerability_id = "example" }, Timestamp(DateTimeOffset.UtcNow));
            await WaitUntilHandled(connection);

            connection.Drop();
            DateTimeOffset from = DateTimeOffset.Parse(ReplayedFrom((await AcceptSubscription()).Item2));
            Assert.InRange(from, DateTimeOffset.UtcNow.AddMinutes(-11), DateTimeOffset.UtcNow.AddMinutes(-10));
        }

        // Such as the zero time of a server that did not set it
        [Theory]
        [InlineData("0001-01-01T00:00:00Z")]
        [InlineData("1970-01-01T00:00:00.000Z")]
        [InlineData("not a time")]
        public async Task HandlesAnEventWithoutAValidTimestamp(string timestamp)
        {
            StartClient();
            (MockConnection connection, _) = await AcceptSubscription();
            await SendEvent(connection, new { vulnerability_id = "example" }, timestamp);
            await SendEvent(connection, new { vulnerability_id = "example" }, timestamp);
            await WaitUntilHandled(connection);
            Assert.Equal(2, TimesHandled("example"));

            connection.Drop();
            Assert.Equal(From, ReplayedFrom((await AcceptSubscription()).Item2));
        }

        // The server does not replay it, so it cannot wait for the failed event to succeed
        [Fact]
        public async Task HandlesAnEventWithoutAValidTimestampThatWaitsBehindAFailedOne()
        {
            environment["EVENTS"] = "vulnerability-created";
            HoldEvents();
            StartClient();
            MockConnection connection = await NextConnection();

            for (int failure = 1; failure <= 2; failure++)
            {
                // Handled only once the subscription is confirmed, so both are waiting by then
                await SendEvent(connection, new { vulnerability_id = StartupHook.FailingEvent });
                await SendEvent(connection, new { vulnerability_id = "example-" + failure }, null);
                await ConfirmSubscription(connection);
                Stopwatch elapsed = Stopwatch.StartNew();
                await client.WaitForOutput("\"vulnerability_id\": \"example-" + failure + "\"");

                // Its success does not shorten the wait of the failed one
                connection = await NextConnection();
                AssertWaited(failure, elapsed);
            }
        }

        [Fact]
        public async Task SkipsAnEventWithoutAValidTimestampThatNotificationFailedToHandle()
        {
            HoldEvents();
            StartClient();
            (MockConnection connection, _) = await AcceptSubscription();
            await SendEvent(connection, new { vulnerability_id = StartupHook.FailingEvent }, null);
            await SendEvent(connection, new { vulnerability_id = "example" });

            await client.WaitForOutput("Failed to handle event - skipping it");
            await client.WaitForOutput("\"vulnerability_id\": \"example\"");
            await WaitForHeartbeatAnswer(connection);
        }

        [Fact]
        public async Task RemembersEveryEventThatAReplayIncludes()
        {
            SetField("maxHandledEvents", 2);
            StartClient();

            // All later than the position, and more than the client remembers of those before it
            for (int i = 0; i < 2; i++)
            {
                (MockConnection connection, _) = await AcceptSubscription();

                for (int second = 0; second < 6; second++)
                {
                    await SendEvent(connection, new { vulnerability_id = "event-" + second }, "2026-01-02T03:04:0" + second + ".000Z");
                }

                await WaitUntilHandled(connection);
                connection.Drop();
            }

            Assert.All(Enumerable.Range(0, 6), second => Assert.Equal(1, TimesHandled("event-" + second)));
        }

        // Only the last event is later than the position. The one before it is handled again, which shows that it is forgotten.
        [Fact]
        public async Task ForgetsTheOldestEventsThatAReplayLeavesOut()
        {
            SetField("maxHandledEvents", 1);
            StartClient();

            for (int i = 0; i < 2; i++)
            {
                (MockConnection connection, _) = await AcceptSubscription();
                await SendWaitingEvents(connection);
                await WaitUntilHandled(connection);
                connection.Drop();
            }

            Assert.Equal(2, TimesHandled("waiting-1"));
            Assert.Equal(1, TimesHandled("waiting-2"));
        }

        // Storing rewrites every event that a replay includes, so after each one the work would grow with the square of their number
        [Fact]
        public async Task DoesNotStoreEveryEventOfALargeBurst()
        {
            const int count = 1000;
            string release = HoldEvents();
            SetField("maxWaitingEvents", count + 1);
            StartClient();
            (MockConnection connection, _) = await AcceptSubscription();

            await SendEvent(connection, new { vulnerability_id = StartupHook.SlowEvent });

            for (int i = 0; i < count; i++)
            {
                await SendEvent(connection, new { vulnerability_id = "event-" + i });
            }

            await WaitForHeartbeatAnswer(connection);
            long before = BytesWritten();
            File.WriteAllText(release, "");
            await WaitUntilHandled(connection);

            // About 45 MB if each event were stored, and includes the output of the client
            Assert.InRange(BytesWritten() - before, 0, 20_000_000);

            // None is left out once no event is waiting
            await WaitForStoredLines(count + 3);
        }

        [Fact]
        public async Task StoresTheLastEventOfABurstThatEndsWithOneThatCannotBeRead()
        {
            // So many that the client does not store an event while another is waiting
            const int count = 150;
            environment["EVENTS"] = "vulnerability-created";
            Store(Enumerable.Range(0, count).Select(i => EventTimestamp + " hash-" + i + " vulnerability-created")
                .Prepend(ReplayTimestamp + " vulnerability-created").ToArray());
            StartClient();
            MockConnection connection = await NextConnection();

            // Handled only once the subscription is confirmed, so all are waiting by then. The first is always stored.
            await SendEvent(connection, new { vulnerability_id = "first" });
            await SendEvent(connection, new { vulnerability_id = "last" });
            await SendUnreadableEvent(connection);
            await ConfirmSubscription(connection);

            await client.WaitForOutput("Failed to read event - skipping it");
            await WaitForStoredLines(count + 3);
        }

        // The file is not emptied before it is written
        [Fact]
        public async Task LeavesNothingOfLongerStoredContent()
        {
            string[] positions = { From + " vulnerability-created", From + " vulnerability-updated" };
            Store(positions.Concat(Enumerable.Range(0, 20).Select(i => "2026-01-01T01:00:00.000Z old-hash-" + i + " vulnerability-created")).ToArray());
            StartClient();
            (MockConnection connection, _) = await AcceptSubscription();
            await SendEvent(connection, new { vulnerability_id = "example" });
            await WaitUntilHandled(connection);

            string[] lines = File.ReadAllText(StoredPath).Split('\n');
            Assert.Equal(3, lines.Length);
            Assert.Equal(ReplayTimestamp + " vulnerability-created", lines[0]);
            Assert.Equal(positions[1], lines[1]);
            Assert.Matches("^" + EventTimestamp + " [^ ]+ vulnerability-created$", lines[2]);
        }

        // A file size limit of 0 fails writes in the same way as a full disk
        [Fact]
        public async Task KeepsTheStoredPositionsWhileTheDiskIsFull()
        {
            // .NET itself would otherwise write executable code to a file in memory
            UseStartupHook("DOTNET_EnableWriteXorExecute", "0");
            StartClient();
            (MockConnection connection, _) = await AcceptSubscription();
            await SendEvent(connection, new { vulnerability_id = "example" });
            await WaitUntilHandled(connection);
            string stored = File.ReadAllText(StoredPath);
            Assert.Contains(ReplayTimestamp + " vulnerability-created", stored);

            LimitFileSize("0");
            await SendEvent(connection, new { vulnerability_id = "full" }, "2026-01-02T04:00:00.000Z");
            await client.WaitForOutput("Failed to store replay timestamp");
            Assert.Equal(stored, File.ReadAllText(StoredPath));

            LimitFileSize("unlimited");
            await SendEvent(connection, new { vulnerability_id = "space" }, "2026-01-02T05:00:00.000Z");
            await WaitUntilHandled(connection);
            Assert.Contains("2026-01-02T04:50:00.000Z vulnerability-created", File.ReadAllText(StoredPath));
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
        public async Task ReconnectsAndReplaysAnEventThatNotificationFailedToHandle()
        {
            string release = HoldEvents();
            StartClient();
            (MockConnection connection, _) = await AcceptSubscription();

            // More than ten minutes apart, so that handling the second would move the position past the first
            await SendEvent(connection, new { vulnerability_id = StartupHook.FailingEvent });
            await SendEvent(connection, new { vulnerability_id = "next" }, "2026-01-02T05:00:00.000Z");
            await client.WaitForOutput("Failed to handle event");

            (connection, JsonElement subscription) = await AcceptSubscription();
            Assert.Equal(From, ReplayedFrom(subscription));
            Assert.Equal(0, TimesHandled("next"));

            File.WriteAllText(release, "");
            await SendEvent(connection, new { vulnerability_id = StartupHook.FailingEvent });
            await SendEvent(connection, new { vulnerability_id = "next" }, "2026-01-02T05:00:00.000Z");
            await client.WaitForOutput("\"vulnerability_id\": \"next\"");
            Assert.Equal(1, TimesHandled(StartupHook.FailingEvent));
        }

        [Fact]
        public async Task WaitsLongerAfterEachFailureOfTheSameEvent()
        {
            HoldEvents();
            StartClient();
            (MockConnection connection, _) = await AcceptSubscription();

            async Task Fail(string name, int seconds)
            {
                Stopwatch elapsed = Stopwatch.StartNew();
                await SendEvent(connection, new { vulnerability_id = StartupHook.FailingEvent + name });
                (connection, _) = await AcceptSubscription();
                AssertWaited(seconds, elapsed);
            }

            await Fail("-1", 1);
            await Fail("-2", 1);

            // One that succeeds before it does not shorten the wait
            await SendEvent(connection, new { vulnerability_id = "earlier" }, "2026-01-02T03:04:05.000Z");
            await Fail("-1", 2);
            await Fail("-2", 2);
        }

        // The update can depend on the creation of its record, which is then replayed first
        [Fact]
        public async Task AsksLastForTheTypeOfAnEventThatFailedTwiceUntilItSucceeds()
        {
            string release = HoldEvents();
            environment["EVENTS"] = "vulnerability-updated,vulnerability-created";
            Store("2026-01-01T00:00:00.000Z vulnerability-updated", "2026-01-01T01:00:00.000Z vulnerability-created");
            StartClient();

            Task Update(MockConnection connection) =>
                SendEvent(connection, new { vulnerability_id = StartupHook.FailingEvent }, type: "vulnerability-updated");

            string[] normal = { "vulnerability-updated", "vulnerability-created" };

            // One failure can be temporary, so the order stays the same after the first
            for (int i = 0; i < 2; i++)
            {
                (MockConnection failing, List<JsonElement> requests) = await AcceptSubscriptions();
                Assert.Equal(normal, requests.SelectMany(EventTypes));
                await Update(failing);
            }

            (MockConnection connection, List<JsonElement> subscriptions) = await AcceptSubscriptions();
            Assert.Equal(new[] { "vulnerability-created", "vulnerability-updated" }, subscriptions.SelectMany(EventTypes));

            await SendEvent(connection, new { vulnerability_id = "created" });
            await client.WaitForOutput("\"vulnerability_id\": \"created\"");
            File.WriteAllText(release, "");
            await Update(connection);
            await WaitUntilHandled(connection);
            connection.Drop();

            (_, subscriptions) = await AcceptSubscriptions();
            Assert.Equal(normal, subscriptions.SelectMany(EventTypes));
        }

        // The server sends the replay of the first request by itself, and merges those of the others
        [Fact]
        public async Task AsksFirstForEachOfTheOtherTypesInTurnWhileAnEventKeepsFailing()
        {
            HoldEvents();
            environment["EVENTS"] = "project-updated,vulnerability-created,vulnerability-updated";
            Store("2026-01-01T00:00:00.000Z project-updated", "2026-01-01T01:00:00.000Z vulnerability-created",
                "2026-01-01T01:00:00.000Z vulnerability-updated");
            StartClient();

            const string together = "project-updated vulnerability-created,vulnerability-updated";

            foreach (string expected in new[]
            {
                together,
                together,
                "project-updated vulnerability-created vulnerability-updated",
                "vulnerability-created project-updated vulnerability-updated"
            })
            {
                (MockConnection connection, List<JsonElement> requests) = await AcceptSubscriptions();
                Assert.Equal(expected, string.Join(" ", requests.Select(request => string.Join(",", EventTypes(request)))));
                await SendEvent(connection, new { vulnerability_id = StartupHook.FailingEvent }, type: "vulnerability-updated");
            }
        }

        // A replayed event has other fields when the access of the user to them has changed
        [Fact]
        public async Task ReturnsToTheNormalOrderWhenAFailedEventSucceedsWithOtherFields()
        {
            Store("2026-01-01T00:00:00.000Z vulnerability-created", "2026-01-01T01:00:00.000Z vulnerability-updated");
            HoldEvents();
            StartClient();

            for (int i = 0; i < 2; i++)
            {
                await SendEvent((await AcceptSubscription()).Item1, new { vulnerability_id = StartupHook.FailingEvent });
            }

            (MockConnection connection, JsonElement first) = await AcceptSubscription();
            Assert.Equal(new[] { "vulnerability-updated" }, EventTypes(first));

            await SendEvent(connection, new { vulnerability_id = "example" });
            await client.WaitForOutput("\"vulnerability_id\": \"example\"");
            connection.Drop();

            (_, first) = await AcceptSubscription();
            Assert.Equal(new[] { "vulnerability-created" }, EventTypes(first));
        }

        [Fact]
        public async Task ReplaysFromTheLastEventWhenItsTimestampCannotBeStored()
        {
            // A directory of that name can be neither read nor written as a file
            Directory.CreateDirectory(StoredPath);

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
        public async Task ReconnectsAtAnIntervalAndSkipsTheHandledEvents()
        {
            SetField("reconnectInterval", 2);
            StartClient();
            (MockConnection connection, _) = await AcceptSubscription();
            await SendEvent(connection, new { vulnerability_id = "example" });

            (connection, JsonElement subscription) = await AcceptSubscription();
            Assert.Equal(ReplayTimestamp, ReplayedFrom(subscription));

            await SendEvent(connection, new { vulnerability_id = "example" });
            await WaitUntilHandled(connection);
            Assert.Equal(1, TimesHandled("example"));
        }

        // Events sent while the client is stopped would otherwise be lost
        [Fact]
        public async Task ReplaysFromTheFirstStartWhenItStopsDuringTheFirstEvent()
        {
            environment.Remove("FROM");
            HoldEvents();

            StartClient();
            (MockConnection connection, JsonElement first) = await AcceptSubscription();
            await SendEvent(connection, new { vulnerability_id = StartupHook.SlowEvent }, Timestamp(DateTimeOffset.UtcNow));
            await client.WaitForOutput("params\n");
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

            HoldEvents();
            StartClient();
            (MockConnection connection, _) = await AcceptSubscription();
            await SendEvent(connection, new { vulnerability_id = "example" });

            await WaitUntilHandled(connection);
            File.Delete(StoredPath);

            await SendEvent(connection, new { vulnerability_id = StartupHook.FailingEvent });
            await client.WaitForOutput("Failed to handle event");
            client.Dispose();

            StartClient();
            (_, JsonElement subscription) = await AcceptSubscription();

            Assert.Equal(ReplayTimestamp, ReplayedFrom(subscription));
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
            Assert.InRange(from, DateTimeOffset.UtcNow.AddMinutes(-11), DateTimeOffset.UtcNow.AddMinutes(-10));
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
            SetField("connectTimeout", 1);

            StartClient();
            using TcpClient first = await client.WaitFor("a connection", cancel => silent.AcceptTcpClientAsync(cancel).AsTask());
            using TcpClient second = await client.WaitFor("a second connection", cancel => silent.AcceptTcpClientAsync(cancel).AsTask());
        }

        // Uses a small stack, so that it runs out soon if each reconnect adds to it
        [Fact]
        public async Task KeepsRunningAfterManyReconnects()
        {
            SetField("retryDelay", 0);
            client = new ClientProcess(directory, environment, stackKilobytes: 256);

            for (int i = 0; i < 1000; i++)
            {
                (MockConnection connection, _) = await AcceptSubscription();

                await WaitForHeartbeatAnswer(connection);
                connection.Drop();
            }
        }

        [Fact]
        public async Task KeepsRunningWhenTheConnectionDropsWhileSubscribing()
        {
            SetField("subscribeTimeout", 2);
            StartClient();
            MockConnection dropped = await NextConnection();
            await Receive(dropped);
            dropped.Drop();

            (MockConnection connection, _) = await AcceptSubscription();

            // Longer than the client waits for the reply
            await Task.Delay(3000, TestContext.Current.CancellationToken);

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

        [Fact]
        public async Task ReconnectsWhenTheServerGoesSilent()
        {
            SetField("heartbeatTimeout", 2);
            StartClient();
            await AcceptSubscription();

            // The server neither closes the connection nor answers when the client closes it
            await NextConnection();

            Assert.Contains("No heartbeat received", client.Output);
        }

        // A heartbeat cannot arrive before the end of the event, so the replies are what tells the server that the client is there
        [Fact]
        public async Task StaysConnectedAndSendsRepliesWhileAnEventArrivesSlowly()
        {
            SetField("heartbeatTimeout", 2);
            SetField("earlyReplyInterval", 1);
            StartClient();
            (MockConnection connection, _) = await AcceptSubscription();

            Task sent = connection.SendSlowly(Event(new { vulnerability_id = "slow" }), 10, TimeSpan.FromMilliseconds(500));

            for (int reply = 0; reply < 3; reply++)
            {
                JsonElement message = await Receive(connection);
                Assert.Equal(JsonValueKind.Null, message.GetProperty("id").ValueKind);
                Assert.Equal(JsonValueKind.String, message.GetProperty("result").ValueKind);
            }

            Assert.False(sent.IsCompleted);
            await sent;
            await WaitUntilHandled(connection);

            Assert.Equal(1, TimesHandled("slow"));
            Assert.DoesNotContain("No heartbeat received", client.Output);
        }

        [Fact]
        public async Task IgnoresTheHeartbeatTimeoutDuringAnOutage()
        {
            SetField("heartbeatTimeout", 2);
            StartClient();
            await AcceptSubscription();
            await client.WaitForOutput("Subscribed to the following events:");

            // Drops the connection and refuses new ones
            server.Dispose();
            await Task.Delay(4000, TestContext.Current.CancellationToken);

            Assert.Contains("failed", client.Output);
            Assert.DoesNotContain("No heartbeat received", client.Output);
        }

        private string StoredPath => Path.Combine(directory, ".replay_timestamp");

        private void Store(params string[] lines) => File.WriteAllText(StoredPath, string.Join("\n", lines));

        // Sets a static field of the client: a time that it waits, in seconds, or a number
        private void SetField(string field, int value) => UseStartupHook(StartupHook.FieldPrefix + field, value.ToString());

        // Until the file that it returns exists, a SlowEvent takes time and a FailingEvent fails
        private string HoldEvents()
        {
            string release = Path.Combine(directory, "release");
            UseStartupHook(StartupHook.ReleaseVariable, release);
            return release;
        }

        private void LimitFileSize(string limit)
        {
            using Process prlimit = Process.Start("prlimit", new[] { "--pid", client.Id.ToString(), "--fsize=" + limit + ":unlimited" });
            prlimit.WaitForExit();
            Assert.Equal(0, prlimit.ExitCode);
        }

        // By the client, to files and to its output
        private long BytesWritten()
        {
            string line = File.ReadLines("/proc/" + client.Id + "/io").Single(line => line.StartsWith("wchar: "));
            return long.Parse(line.Substring("wchar: ".Length));
        }

        private static string Timestamp(DateTimeOffset time)
        {
            return time.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'.'fff'Z'", CultureInfo.InvariantCulture);
        }

        // Allows for the time that it takes to connect
        private static void AssertWaited(int seconds, Stopwatch elapsed)
        {
            Assert.InRange(elapsed.Elapsed.TotalSeconds, seconds - 0.1, seconds + 0.9);
        }

        // Relies on Notification() printing the event
        private int TimesHandled(string id) => client.Output.Split("\"vulnerability_id\": \"" + id + "\"").Length - 1;

        private async Task AssertNoConnectionUntilReleased(string release)
        {
            Task<MockConnection> next = server.NextConnection(TestContext.Current.CancellationToken);
            await Task.Delay(2500, TestContext.Current.CancellationToken);
            Assert.False(next.IsCompleted);

            File.WriteAllText(release, "");
            accepted = next;
        }

        private void UseStartupHook(string name, string value)
        {
            environment["DOTNET_STARTUP_HOOKS"] = typeof(StartupHook).Assembly.Location;
            environment[name] = value;
        }

        private void StartClient() => client = new ClientProcess(directory, environment);

        private Task<MockConnection> NextConnection()
        {
            Task<MockConnection> next = accepted;
            accepted = null;
            return client.WaitFor("a connection", cancel => next ?? server.NextConnection(cancel));
        }

        private Task<JsonElement> Receive(MockConnection connection) => client.WaitFor("a message", connection.Receive);

        // As AcceptSubscriptions(), with only the first
        private async Task<(MockConnection, JsonElement)> AcceptSubscription()
        {
            (MockConnection connection, List<JsonElement> subscriptions) = await AcceptSubscriptions();
            return (connection, subscriptions[0]);
        }

        // Waits for the client to connect and subscribe, and confirms the subscriptions
        private async Task<(MockConnection, List<JsonElement>)> AcceptSubscriptions()
        {
            MockConnection connection = await NextConnection();
            List<JsonElement> subscriptions = new List<JsonElement>();

            while (subscriptions.Sum(subscription => EventTypes(subscription).Count()) < environment["EVENTS"].Split(',').Length)
            {
                subscriptions.Add(await ConfirmSubscription(connection));
            }

            return (connection, subscriptions);
        }

        private static Task Refuse(MockConnection connection, string id, int code, string message = "refused")
        {
            return connection.Send(new { jsonrpc = "2.0", id, error = new { code, message } });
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

        private static Task SendEvent(MockConnection connection, object data, string timestamp = EventTimestamp, string type = "vulnerability-created")
        {
            return connection.Send(Event(data, timestamp, type));
        }

        private static object Event(object data, string timestamp = EventTimestamp, string type = "vulnerability-created")
        {
            return new
            {
                jsonrpc = "2.0",
                method = type,
                @params = new { timestamp, data }
            };
        }

        // Its timestamp is not a string
        private static Task SendUnreadableEvent(MockConnection connection)
        {
            return connection.SendText(
                "{\"jsonrpc\":\"2.0\",\"method\":\"vulnerability-created\",\"params\":" +
                "{\"timestamp\":1767323045678,\"data\":{\"vulnerability_id\":\"unreadable\"}}}");
        }

        private Task WaitForStoredLines(int count) => client.WaitFor(count + " stored lines", async cancel =>
        {
            while (File.ReadAllText(StoredPath).Split('\n').Length != count)
            {
                await Task.Delay(10, cancel);
            }

            return true;
        });

        // Far enough apart that the client no longer remembers the first once it has handled the second
        private static async Task SendWaitingEvents(MockConnection connection)
        {
            await SendEvent(connection, new { vulnerability_id = "waiting-1" }, "2026-01-02T04:00:00.000Z");
            await SendEvent(connection, new { vulnerability_id = "waiting-2" }, "2026-01-02T05:00:00.000Z");
        }

        // The answer shows that the client has received the events before it
        private async Task WaitForHeartbeatAnswer(MockConnection connection)
        {
            await connection.Send(new { jsonrpc = "2.0", method = "heartbeat", id = "heartbeat-1" });
            Assert.Equal("heartbeat-1", (await Receive(connection)).GetProperty("id").GetString());
        }

        // The client handles events in order, so the output of one more shows that those before it have been handled.
        // Without a timestamp, it does not move the replay position.
        private async Task WaitUntilHandled(MockConnection connection)
        {
            string id = "last-" + Guid.NewGuid();
            await SendEvent(connection, new { vulnerability_id = id }, null);
            await client.WaitForOutput("\"vulnerability_id\": \"" + id + "\"");
        }

        private static string ReplayedFrom(JsonElement subscription)
        {
            return subscription.GetProperty("params").GetProperty("from").GetString();
        }
    }
}
