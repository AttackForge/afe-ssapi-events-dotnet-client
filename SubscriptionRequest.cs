using System.Text.Json.Serialization;

namespace com.attackforge
{
    public class SubscriptionRequest
    {
        [JsonPropertyName("jsonrpc")]
        public string JsonRPC { get; set; }

        [JsonPropertyName("method")]
        public string Method { get; set; }

        // Left out of a ping: JSON-RPC does not allow null
        [JsonPropertyName("params")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public SubscriptionParams Params { get; set; }

        [JsonPropertyName("id")]
        public string ID { get; set; }
    }
}
