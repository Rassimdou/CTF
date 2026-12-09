# Verification notes

Every entry has a named challenge, a central solving idea, a difficulty label,
and a public source link. The six files are restricted-execution Misc topics:
shell jails, language/DSL jails, Python and dynamic-language jails,
JavaScript/browser sandboxes, VM/emulator escapes, and native restricted
services.

The repository audit passes:

```text
6 topic files
50 entries per file
50 links per file
50 unique URLs per file
300 total entries
```

The source mix includes CTFtime pages, original team repositories, independent
blogs, GitHub/GitLab writeups, and official or author-hosted challenge notes.
The central idea was checked against the linked writeup rather than inferred
only from a challenge title.

No mirror-page callback instructions or prompt-injection text were copied into
this repository. Live HTTP availability should still be rechecked from a
networked environment because restricted shells can return false `000`
results for all external hosts.
