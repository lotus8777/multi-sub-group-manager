namespace MultiSubManager.Services;

public sealed record ToastMessage(Guid Id, string Text, bool IsError);

public sealed class ToastService
{
    private readonly List<ToastMessage> _messages = [];
    public IReadOnlyList<ToastMessage> Messages => _messages;

    public event Action? OnChange;

    public void Show(string text, bool isError = false)
    {
        var msg = new ToastMessage(Guid.NewGuid(), text, isError);
        _messages.Add(msg);
        OnChange?.Invoke();

        _ = Task.Run(async () =>
        {
            await Task.Delay(3500);
            Dismiss(msg.Id);
        });
    }

    public void Dismiss(Guid id)
    {
        if (_messages.RemoveAll(m => m.Id == id) > 0)
            OnChange?.Invoke();
    }
}
