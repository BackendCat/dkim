# Security

A report is wanted for:

- a signature that holds here though its text, its key or its time doesn't fit;
- a field or a part of the body that is not signed and isn't named as such, or a WHOLE for a mail with such a part;
- an address that isn't the one in the only From field, or a wrong word for how the signer stands to it. A From that a mail program of today
  reads in another way, although it gets WHOLE here, counts too;
- text of a mail that changes what the terminal shows of the rest, or that gets into a name for `dig`;
- a mail below 100 MB that makes the program fail, or that costs more than [the bounds](docs/guarantees.md#promises);
- a definition in a `specs/` folder that isn't what its RFC says;
- a theorem that is stated so that it is empty, or a build rule that turns proofs off without saying so.

Not a vulnerability, since [the list of promises](docs/guarantees.md#what-we-do-not-promise) says it: that a mail with a signature isn't from
the person in From, that a mail can be sent again to others, and that a record from DNS can be wrong. A hole in Rattle's compiler or in
AnTT belongs to [Rattle](https://github.com/anthropics/rattle).

## How to report

Use "Report a vulnerability" on the Security tab of the repository, which is private. Please do not open a public issue before there is a
fix. Say the version, what you called, and what you saw. Never send a real mail: make one that shows the fault.

Only the latest version is maintained.
