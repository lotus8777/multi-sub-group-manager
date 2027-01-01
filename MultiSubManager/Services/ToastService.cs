using System.Collections.Immutable;

namespace MultiSubManager.Services;

public sealed record ToastMessage(Guid Id, string Text, bool IsError);

public sealed class ToastService
{
    private const int MaxMessages = 5;
    private ImmutableList<ToastMessage> _messages = [];
    public IReadOnlyList<ToastMessage> Messages => _messages;

    public event Action? OnChange;

    public void Show(string text, bool isError = false)
    {
        var msg = new ToastMessage(Guid.NewGuid(), text, isError);
        ImmutableInterlocked.Update(ref _messages, list =>
        {
            var next = list.Add(msg);
            if (next.Count > MaxMessages)
                next = next.RemoveRange(0, next.Count - MaxMessages);
            return next;
        });
        OnChange?.Invoke();

        _ = Task.Run(async () =>
        {
            await Task.Delay(3500);
            Dismiss(msg.Id);
        });
    }

    public void Dismiss(Guid id)
    {
        if (ImmutableInterlocked.Update(ref _messages, list => list.RemoveAll(m => m.Id == id)))
            OnChange?.Invoke();
    }
}
