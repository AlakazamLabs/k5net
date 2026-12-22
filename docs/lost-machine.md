# A machine is lost or stolen

Cut it off now. Finding it later is no problem: you can let it back in.

## Cut it off

On a Mac that holds one of the network's approval keys:

```
sudo k5net suspend laptop-1 --approver <your approver name>
```

Touch ID asks once, and says which machine it is. Name the machine by its name in the
network (`laptop-1.k5net` is `laptop-1`), or by at least 4 digits of its peer id. To look
first and sign nothing, add `--show`.

This works with the signer down. One approval is enough, except for a hub or the signer's
machine: those need two. The command then writes a `.partial` file; carry it to the second
approver's Mac and run

```
sudo k5net suspend --from <file> --approver <their approver name>
```

## What it does

- **At once, on this machine:** its sessions with the lost machine end, and nothing goes
  to it or comes from it.
- **Then everywhere the notice reaches.** This machine sends the notice to every machine
  it has a session with, and each of those does the same. The command says how many it
  sent it to. It can't know who received it.
- **A machine that is off** gets it with its next session.
- **The lost machine is told too,** by a hub, the next time it connects.
- **No session at all?** The command says where the notice's file is. Carry it to any
  machine of the network and run `k5net suspend --from <file>` there. It needs no approval
  key.

`k5net status`, on any machine, shows each suspension in force: the machine, the notice,
the approval key that signed it and how long ago it arrived.

## What it does not do

- **It does not protect what is already on the lost machine.** Files, passwords and
  logins on it are only as safe as its disk encryption and its screen lock. Change what it
  could open.
- **It does not cut it off from anything but this network.**
- **It does not take an approval key away.** If the lost machine is an approver's Mac, its
  key still counts wherever someone can use it. Cut the machine off
  (`--approver-machine` says you mean it), then drop its key: `k5net reroot help`.
- **It is not for good.** When the signer is up, remove the machine: `k5net approve remove
  laptop-1 --approver <name>`, then `k5net publish 23` with the file that writes.

## When it refuses

| It says | Do |
|---|---|
| suspended already | nothing: it is cut off. `k5net status` shows by whom |
| no single member of that name | check the name, or use the peer id `k5net status` shows |
| stale knowledge | this machine has heard no hub for 5 minutes. Get it online and try again in a minute, or add `--stale` to go ahead. Then check `k5net status` later: if the network's keys were changed meanwhile, the suspension ends and must be made again |
| it is this machine, or an approver's | read what it says; if you mean it, add the switch it names |
| the daemon did not take it | the notice is signed and in the file it names. Run `k5net suspend --from <file>` here once the daemon is up, or on another machine |

## Undo it

The machine is found, and you trust it still. Letting it back in takes **two** approvals
and the signer:

```
sudo k5net reinstate laptop-1 --approver <first>
sudo k5net reinstate laptop-1 --approver <first> --confirm <entry id it showed>
```

That writes a `.partial` file. On the second approver's Mac, `sudo k5net approve <file>
--approver <second>` shows it, and the same with `--confirm <entry id>` approves it and
writes a `.submit` file. Run these in k5net's state directory, where the files go. Then
send it:

```
sudo k5net publish 23 <file>.submit
```

The machine is back within a minute or so of the signer's answer, if it is on. It keeps
its keys and its address. If you don't trust it any more, remove it and add it again with
new keys.

If it can reach no hub, carry the reinstate to it: `sudo k5net export entry <entry id>
<file>` on an approver's machine, `sudo k5net import <file>` on the one that was cut off.

If two people suspended the machine at the same time, there can be two notices. The
reinstate lifts every one this machine has seen. If the machine is cut off again
afterwards, `k5net status` shows the other notice: reinstate it once more.
