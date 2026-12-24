# AttackForge Enterprise Self-Service Events API
## .NET 10 Client v1.0.0

  * [Git](https://github.com/AttackForge/afe-ssapi-events-dotnet-client.git)
  * [Support](https://support.attackforge.com/app/automations-and-integrations/self-service-events-api)

## Overview

This document will help you to get started with using the Self-Service Events API and a .NET 10 client.

You can use the Self-Service Events API to:

  * Receive real-time notifications on vulnerabilities for your projects,
  and export them into your vulnerability management and/or ticketing systems.
  * Receive real-time notifications on vulnerabilities for your projects,
  and update your existing dashboard applications with live notifications.
  * Receive real-time notifications on new projects and changes to existing projects.
  * Receive real-time notifications when testing starts & stops daily on your projects.
  * Receive real-time notifications when vulnerabilities are ready for retesting,
  closed or re-opened.
  * Receive real-time notifications on audit logs and user activities.

## Prerequisites

In order to receive events, you must first get access to events by your administrators.

Authentication to the Self-Service Events API is controlled using an API key.

If you do not already have an existing API key, you can generate one within the AttackForge application.

You can also check which events you have access to within the AttackForge application.

In order to access the Self-Service Events API, you must meet the following conditions:

  * You must have a valid Self-Service API key;
  * You must be provided with access to Events by the Administrators;
  * You must have .NET 10 SDK installed
  * You must have Network access to your AttackForge Enterprise tenant

Your key is static and does not expire. You can request a new key at any time within the application.

All requests to the Events API must be made over HTTPS. Calls made over plain HTTP will fail. 
You must authenticate all requests.

## Accessing the Events API

Access to the Events API, including scope of data available, is restricted to the users' data within 
the application. This means that an Administrators' API key cannot access all events or data in the system.

By default, every user in the system does not have access to any of the Events. 
Access to the Events API must be provided explicitly by an Administrator, and is controlled on an 
individual event basis.

A user can see their access to the Events API by viewing the My Events section within the SSAPI module 
in the application. An Administrator can provide access to the Events API for a user by accessing 
the Users module.

## Setting up your client

### Step 1: Download the .NET 10 client
You can download or clone the .NET 10 client from AttackForge public Git repository:

#### Website
* [Web](https://github.com/AttackForge/afe-ssapi-events-dotnet-client.git)

#### Clone
	git clone https://github.com/AttackForge/afe-ssapi-events-dotnet-client.git

#### Direct download
* [Zip](https://github.com/AttackForge/afe-ssapi-events-dotnet-client/archive/refs/heads/main.zip)

### Step 2: Run client
Run following command, substituting variables below with your configuration details:

	$ HOSTNAME="YOUR-AFE-HOSTNAME" EVENTS="YOUR-EVENTS" X_SSAPI_KEY="YOUR-API-KEY" dotnet run

An example is included below for reference:

	$ HOSTNAME="demo.attackforge.com" EVENTS="vulnerability-created,vulnerability-updated" X_SSAPI_KEY="q9ef672kqZIQymCZRuiKMeWbeaXEzBzqRCfGcpWEpoBNU2Bk4UmtktsZVDDgRzlC0BOHH9x0y4EzbBGeSKO9PRskEmHATXHs2sVe7tS98U0DuDFjH0RdPFWUpgZDWgIESy9yNDesm6Xi8C9HsikddyBKsATXat2604dPrr4Ca86J8Y5IkEnqUwYzw3MoSbzHeXZ0DKHqKz6Icv9dtrsnAFzpXg1P423uRllq4LqFjP4J8hAtrWZ9296h3uh9B5Vp" dotnet run

If your client is successfully subscribed to the events, you should see similar output in your terminal:

	Subscribed to the following events: [ 'vulnerability-created', 'vulnerability-updated' ]

After a restart there can be several of these lines, because event types with different replay positions
are subscribed to separately. The client also reconnects every hour, so that events resume after your
access to them was removed and then restored.

Your client is now working and you will see new events output to the terminal as they are 
pushed from AttackForge.

You can now work on your integration code to start actioning these events.
Open Program.cs with a text editor - the file is located in your client directory.
Your code will replace the following section within this file:

    # ENTER YOUR INTEGRATION CODE HERE
    # method contains the event type e.g. vulnerability-created
    # params contains the event body e.g. JSON object with timestamp & vulnerability details

### How events are handled

  * Events are handled one at a time, in the order they arrive. An event counts as handled when
  `Notification()` returns without an exception, so wait in it for any asynchronous work, such as with
  `.GetAwaiter().GetResult()`. Do not make it `async void`.
  * If your code throws an exception, the client reconnects and receives that event again. Later events wait
  until it succeeds. The client waits 1 second before it reconnects, and twice as long after each further
  failure of that event, up to 1 minute. To skip an event that cannot be handled, catch the exception.
  An event without a valid timestamp cannot be received again, so the client logs its failure and goes on.
  * After a reconnect or restart, the missed events of one type arrive before those of another, so an update
  can arrive before the event that created the record. Throw an exception for such an update: from its second
  failure on, the client asks for the events of another type first each time it reconnects, until the update
  succeeds. With several event types, that can take a few more failures.
  * The same event can arrive more than once, for example when the client stops while handling it, or when
  your access to some of its fields changes before it is replayed. When an event arrives over ten minutes late
  and your code fails to handle it, older events than the client remembers can arrive again with it. Make sure
  that your code can handle an event twice.
  * The client does not limit how long `Notification()` can take. While it runs, no other event is handled,
  and the client does not reconnect if the connection drops. Set a time limit on any request your code makes.

## Missed events

The client keeps a replay position for each event type in a file named `.replay_timestamp`, in the directory
you run it from. The position is ten minutes before the latest event handled, because events do not always
arrive in the order of their timestamps. When the client reconnects or restarts, it receives the events of
each type later than its position, and skips those it remembers handling.

  * On the first start there is no stored position, so the client receives events from ten minutes before it
  starts. To receive earlier ones, set the environment variable `FROM` to an ISO 8601 timestamp, such as
  `2026-01-31T00:00:00.000Z`. A time without a time zone is UTC.
  * Once a position is stored for an event type, `FROM` is ignored for it. To use `FROM` again for every type,
  stop the client and delete the file.
  * Keep the file when you move or redeploy the client. In a container, store it on a volume. If it is lost,
  events sent while the client was stopped are missed unless you set `FROM`.
  * Run each copy of the client from its own directory, so that they do not share the file.
  * An event that AttackForge sends over ten minutes late is missed if it was sent while the client was not
  connected, or if the client had not read it when the connection ended, for example because too many events were
  waiting. Its timestamp can then be earlier than the position. The second case is unlikely while `Notification()`
  keeps up with the events.

## Troubleshooting

  * **"Subscription request ... failed" and "Trying again":** the server refused the subscription because of a
  temporary error, or because you have no access to any event (code `-32001`). The client keeps trying, up to
  1 minute apart, and receives events once your access is given or restored.
  * **The client exits with "The request is wrong":** trying again does not change the result. Check the error
  printed before it, and the values of `EVENTS` and `FROM`.
  * **The client exits with "Trying again does not help":** the server refused the connection with status 403, or
  closed it because your API key or the AttackForge licence is no longer valid. Fix the cause, then start the
  client again. It does not restart itself after it exits.
  * **"Check X_SSAPI_KEY":** the server refused the connection with status 401, because the API key is wrong or
  the server could not read it. The client tries again every 5 minutes.
  * **The client keeps printing connection errors:** it tries again after 1 second, and waits twice as long after
  each further failure, up to 1 minute. Check `HOSTNAME`, `PORT` and your network access to the tenant.
  * **"Waiting for Notification() to finish before reconnecting":** the connection dropped, or was closed for the
  hourly reconnect, while your code was still handling an event. The client reconnects when your code finishes.
  * **"Too many events are waiting":** events arrive faster than your code handles them. The client keeps up to
  1000 waiting events in memory. It handles those first, then reconnects and receives the rest.
  See "Missed events" for the exception.
