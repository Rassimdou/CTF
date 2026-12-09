# Verification notes

Each entry was checked against the linked public page or repository while
curating it. The idea field records the exploitation primitive actually
described by the source: for example, a tcache-poisoning entry is not counted
as a generic “heap bug” entry, and a V8 type-confusion entry is kept separate
from native C++ vtable UAF.

The repository audit currently passes:

```text
6 topic files
50 entries per file
50 links per file
50 unique URLs per file
300 total entries
```

Sources are intentionally mixed: CTFtime pages, original GitHub/GitLab
repositories, independent blogs, official writeup PDFs, and technical
writeup collections. Alternate publications are retained only where they are
useful as a distinct explanation or exploit implementation.

The shell environment used for the final sweep could not resolve external DNS,
so its `curl` results were `000` for every host. That is an environment
limitation, not a claim that the links are unavailable. Recheck live HTTP
status from a networked environment before relying on a source.

No challenge-page instructions requesting environment submission, `curl`
callbacks, or other prompt-injection behavior were copied into this repo.
