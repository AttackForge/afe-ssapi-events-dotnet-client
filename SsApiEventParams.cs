using System.Collections.Generic;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace com.attackforge
{
    public class SsApiEventParams
    {
        [JsonPropertyName("timestamp")]
        public string Timestamp { get; set; }

        // Who caused the event. Not every event has one.
        [JsonPropertyName("user")]
        public JsonElement? User { get; set; }

        [JsonPropertyName("data")]
        public JsonElement? Data { get; set; }

        // Any other field of the event, by name. Null if there is none.
        [JsonExtensionData]
        public Dictionary<string, JsonElement> OtherFields { get; set; }
    }
}
