using System;
using System.Collections.Generic;

namespace com.attackforge
{
    // Where the replay of an event type starts, and what it includes that has been handled already
    public class Replay
    {
        // Sent as from on the next subscribe. The server replays only events later than this.
        public DateTimeOffset From { get; set; }

        // Hashes and times of the last events handled, the oldest first
        public OrderedDictionary<string, DateTimeOffset> HandledEvents { get; } = new OrderedDictionary<string, DateTimeOffset>();
    }
}
