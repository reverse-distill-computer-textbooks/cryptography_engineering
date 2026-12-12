# Reading map

The [publisher's contents](https://catalogimages.wiley.com/images/db/pdf/9780470474242.toc.pdf) fixes the scope: Wiley 2010, ISBN 9780470474242, five parts and 23 chapters. These notes are written to be studied on their own: each chapter teaches its topics in full, with definitions, derivations, worked examples checked by running code, common exam traps, and practice questions with complete solutions. The book is the reference: its section numbering is kept, so you can look up any topic there for the authors' own discussion. Every explanation and exercise here is original.

Each chapter file follows the same pattern: learning goals, the book's numbered sections in order, worked examples, a "Common mistakes / exam traps" list, a summary, and practice questions. Work the practice questions before reading the solutions.

![Diagram linking requirements, verified mechanisms, and the full key lifecycle](../images/boundaries.svg)

## Read properties before algorithms

1. **1–2: Foundations.** [Start with the threat model](01.md). Write down which bytes are secret, which actions need authorization, which events must be fresh, and who is trusted. A single primitive does not cover that list.
2. **3–8: Messages.** [Start with the block cipher abstraction](03.md). Compare privacy, integrity, sequence and identity separately. In a secure channel, ask when incoming bytes become safe for the application to act on.
3. **9–15: Establishment.** [Start with randomness](09.md). Explain how entropy, identities, algorithm choices and transcript agreement contribute to session keys. A shared secret alone is not proof of who is on the other end.
4. **16–21: Lifecycle.** [Start with clocks](16.md). Track keys from enrollment through expiry, revocation and destruction. Who owns recovery, and which steps can run safely during an outage?
5. **22–23: Review.** [Start with standards](22.md). Make conformance, deployment policy and review separate acceptance criteria. Each answers a different question.

## Carry one system through the book

A campus energy meter sends hourly readings to a collector. The collector must distinguish an authentic reading from a malformed one, associate the reading with an enrolled meter, reject duplicate accounting, and keep audit data readable across key rotations. Compare what you can decide with a message authenticator, an authenticated channel, a replay policy, and an enrollment record. None substitutes for the others. Work through both [paired labs](labs.md), then write an acceptance rule for each layer of this fictional system.

## Review an implementation safely

Use public test vectors, synthetic inputs and instrumented ownership checks. Ask what happens after a failure, not just whether a primitive returns an error. Never let a failed check mutate application state. Don't infer that a passing test suite proves a design is secure. Refer to a maintained protocol specification, such as [RFC 8446](https://www.rfc-editor.org/rfc/rfc8446) for TLS 1.3, alongside deployment-specific policy. The guide's older examples are for historical comparison.
