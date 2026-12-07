namespace Nava.Core;

// Producers never enqueue dispatcher work or grow memory when the UI is busy.
public sealed class BoundedLogBuffer(int capacity = 400)
{
    private readonly object _sync = new();
    private readonly Queue<string> _pending = new(capacity > 0 ? capacity : throw new ArgumentOutOfRangeException(nameof(capacity)));
    private long _dropped;

    public bool HasPending { get { lock (_sync) return _pending.Count > 0; } }
    public void Write(string text)
    {
        lock (_sync)
        {
            if (_pending.Count == capacity) { _pending.Dequeue(); _dropped++; }
            _pending.Enqueue(text.Length <= 1600 ? text : text[..1600] + "…");
        }
    }
    public string[] Drain()
    {
        lock (_sync)
        {
            if (_pending.Count == 0) return [];
            if (_dropped > 0)
            {
                _pending.Dequeue();
                var batch = new[] { $"Log burst: {_dropped + 1} earlier messages omitted." }.Concat(_pending).ToArray();
                _pending.Clear(); _dropped = 0;
                return batch;
            }
            var result = _pending.ToArray();
            _pending.Clear();
            return result;
        }
    }
    public void Clear() { lock (_sync) { _pending.Clear(); _dropped = 0; } }
}
