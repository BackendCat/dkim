# Forwarding, lists and ARC

Run these calls from the repository root with the supplied test records.
A verdict concerns the message you have, at the time you give, with the
keys you supply. It cannot recover the state of the message at another hop.

| Command | What the example tells you |
|---|---|
| `dkim-check examples/keys examples/newsletter.eml` | The service signature holds for a different domain. The shop signature covers the message and matches From. Status 0. |
| `dkim-check examples/keys examples/forwarded.eml` | A server added Received. The shop signature survived. Status 0 says nothing about that new line or the route. |
| `dkim-check examples/keys examples/list.eml` | A list added a footer. The shop's body check fails. The list signed the new body under its own name. From still names the shop. Status 6. |
| `dkim-check --by club.example examples/keys examples/list.eml` | The list's signature counts for the filter. The address still differs. Status 6. |

A list that rewrites From to its own address and signs again can get
status 0 for the list. That says nothing about the original poster.
A personal forward often quotes text in a new message. Its signature
can authenticate the new domain and cover the quotation without proving
who wrote it. For an attached original, extract its intact bytes and
check it separately with its own records and receipt time.

## A chain can carry a report

[ARC (RFC 8617)](https://www.rfc-editor.org/rfc/rfc8617) lets a handling
domain attach a set of fields. ARC-Authentication-Results records what it
observed. ARC-Message-Signature covers the message at that hop. ARC-Seal
binds the set into the chain. A receiver can validate the chain and decide
whether it trusts the domains making those reports. A valid seal does
not establish that a report is true. The receiver needs a trust policy
and must know which service saw the original.

This program neither creates nor validates ARC sets. It does not rely on
an Authentication-Results line, a seal or an earlier pass to repair a
failed DKIM check. It cannot decide SPF from a saved message or predict
whether a receiving service will accept it. For a forwarding dispute,
keep the original if available, the received copy, trusted receiver logs
and key records from the relevant times. Check each copy independently.
Consult the receiving service about its ARC and DMARC decisions.

## Compare two copies

With `dkim-check mail.keys received.eml --compare original.eml`, standard
output and status still describe received.eml. A bad first file or an
unwritable comparison gives status 2. To check the first copy too,
run the ordinary command with its own keys and arrival time.

Standard error lists up to 20 changed field names in alphabetical order,
at most 64 bytes each. A shortened name also gives the position of
its first occurrence, counting from zero in the indicated copy.
For each name the raw fields are compared in
order, including spelling, folding, duplicates and unsigned fields.
Moving a field past one of another name alone does not count.
A new Received field is common. ARC fields are compared like any others.

For each body form, simple and relaxed, a difference gives the first
offset from zero and both sizes in bytes. If one is a prefix, the offset
is its length. This compares the entire normalized body even with l=.
A difference after that length can leave the signature valid.
The comparison uses both copies in memory and is a diagnostic only.
It cannot tell which hop made a change or whether that caused a failure.
