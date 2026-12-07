using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Collections.Specialized;
using System.ComponentModel;
using System.Linq;

namespace Nava.App;

public sealed class LogCollection : ObservableCollection<string>
{
    public void AppendBatch(IReadOnlyList<string> batch)
    {
        if (batch.Count == 0) return;
        CheckReentrancy();
        var keep = System.Math.Max(0, 400 - batch.Count);
        var retained = Items.TakeLast(keep).ToArray();
        Items.Clear();
        foreach (var line in retained) Items.Add(line);
        foreach (var line in batch.TakeLast(400)) Items.Add(line);
        // WPF's item generator receives a single consistent snapshot, never a
        // nested ScrollIntoView during an Add/Remove notification.
        OnPropertyChanged(new PropertyChangedEventArgs(nameof(Count)));
        OnPropertyChanged(new PropertyChangedEventArgs("Item[]"));
        OnCollectionChanged(new NotifyCollectionChangedEventArgs(NotifyCollectionChangedAction.Reset));
    }
}
