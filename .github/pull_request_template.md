<!--
Write for a reviewer who has not seen the conversation that produced this change.
Delete a section only if it truly has nothing to say; "None" is an answer.
-->

## Why

<!-- The problem, in terms of what someone saw or could not do. Include the error text or the
     behaviour. One short paragraph; link the issue or earlier PR if there is one. -->

## What changed

<!-- Bullets, in terms of behaviour first and files second. Name new settings, routes,
     permissions, config keys and anything a user will now see. -->

-

## How it was verified

<!-- What you ran and what it showed: test files, a live run, a screenshot. Say which
     environment (local tests, a real tenant, a deployed instance). -->

-

## Not verified

<!-- Paths you did not run, assumptions you could not check, behaviour that depends on
     something outside this repo. If everything was exercised, write "Nothing known". -->

-

## Reviewer notes

<!-- Trade-offs, anything that grants access or widens a permission, anything irreversible,
     migrations, and what you deliberately left out. -->

-

## After merge

<!-- Does this need a release tag, an image pull, a config value or a rebuild before it
     takes effect? Say exactly what, and in what order. Write "Nothing" if it takes effect on deploy. -->

-

## Checklist

- [ ] Tests added or updated for the behaviour above (new tests sit above any `__main__` runner)
- [ ] Docs changed, or a `Docs: none — <why>` trailer is on a commit (the `docs-gate` job)
- [ ] No secret or real credential in code, tests or this description (gitleaks scans every commit)
- [ ] A new Tailwind class means `scripts/build_css.sh` was run and `tailwind.css` committed
- [ ] Added `web_dashboard/` lines that no test can run carry a `Coverage: none — <why>` trailer
