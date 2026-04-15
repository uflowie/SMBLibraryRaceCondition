# EndReceive After Close

The main finding from this repro is:

`Socket.EndReceive()` can still return bytes even after `Disconnect()` has already closed the socket and disposed SMBLibrary's receive buffer.

What decides the outcome is not "is the socket closed now?", but whether that specific async receive had already completed with data or had been canceled.

## Case 1: `EndReceive()` Throws

This is the safe late-callback path from `client.out.log` for `conn=2`:

```text
35:[SMBLibraryTrace ...] ReceiveCallback posted next BeginReceive conn=2 socketConnected=True bufferNull=False asyncResult=id=03F8B095 task=status=WaitingForActivation exception=null result=n/a
36:[SMBLibraryTrace ...] Disconnect lock acquired conn=2 socketConnected=True bufferNull=False
37:[SMBLibraryTrace ...] Disconnect disposed receive buffer conn=2 socketConnected=False bufferNull=True
45:[SMBLibraryTrace ...] ReceiveCallback enter conn=2 socketConnected=False bufferNull=True asyncResult=id=03F8B095 task=status=Faulted exception=System.AggregateException[System.Net.Sockets.SocketException:The I/O operation has been aborted because of either a thread exit or an application request.] result=n/a
48:[SMBLibraryTrace ...] ReceiveCallback lock acquired conn=2 socketConnected=False bufferNull=True asyncResult=id=03F8B095 task=status=Faulted exception=System.AggregateException[System.Net.Sockets.SocketException:The I/O operation has been aborted because of either a thread exit or an application request.] result=n/a
52:[SMBLibraryTrace ...] ReceiveCallback EndReceive SocketException=The I/O operation has been aborted because of either a thread exit or an application request. conn=2 socketConnected=False bufferNull=True asyncResult=id=03F8B095 task=status=Faulted exception=System.AggregateException[System.Net.Sockets.SocketException:The I/O operation has been aborted because of either a thread exit or an application request.] result=n/a
```

What this shows:

- `Disconnect()` already ran
- the socket is already closed: `socketConnected=False`
- the receive buffer is already gone: `bufferNull=True`
- the wrapped async receive is `task=status=Faulted`
- `EndReceive()` throws `SocketException`

## Case 2: `EndReceive()` Returns Bytes

This is the crash path from `client.out.log` for `conn=305`:

```text
3408:[SMBLibraryTrace ...] ReceiveCallback posted next BeginReceive conn=305 socketConnected=True bufferNull=False asyncResult=id=00B8563B task=status=WaitingForActivation exception=null result=n/a
3409:[SMBLibraryTrace ...] Disconnect lock acquired conn=305 socketConnected=True bufferNull=False
3410:[SMBLibraryTrace ...] ReceiveCallback enter conn=305 socketConnected=True bufferNull=False asyncResult=id=00B8563B task=status=RanToCompletion exception=null result=72
3411:[SMBLibraryTrace ...] Disconnect disposed receive buffer conn=305 socketConnected=False bufferNull=True
3414:[SMBLibraryTrace ...] ReceiveCallback lock acquired conn=305 socketConnected=False bufferNull=True asyncResult=id=00B8563B task=status=RanToCompletion exception=null result=72
3415:[SMBLibraryTrace ...] ReceiveCallback EndReceive returned bytes=72 conn=305 socketConnected=False bufferNull=True asyncResult=id=00B8563B task=status=RanToCompletion exception=null result=72
```

What this shows:

- `Disconnect()` already ran
- the socket is already closed: `socketConnected=False`
- the receive buffer is already gone: `bufferNull=True`
- but the wrapped async receive is `task=status=RanToCompletion`
- `EndReceive()` still returns `72`
