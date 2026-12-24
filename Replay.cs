using System;
using System.Collections.Generic;

namespace com.attackforge
{
    // Where a replay starts, and what it includes that has been handled already
    public class Replay
    {
        // Sent as from on the next subscribe. The server replays only events later than this.
        public string From { get; set; }

        // Hashes and times of the handled events that are later than From
        public Dictionary<string, DateTimeOffset> HandledEvents { get; } = new Dictionary<string, DateTimeOffset>();
    }
}
