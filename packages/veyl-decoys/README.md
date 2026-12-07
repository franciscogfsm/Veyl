# veyl-decoys

Bait for attack bots and AI pentest agents, for sites protected by [Veyl](https://github.com/franciscogfsm/Veyl).

In your project folder, run the command from your Veyl dashboard (Protection > Robots.txt trap):

```
npx veyl-decoys /internal-api-xxxxxxxxxx
```

Then deploy. That's it.

## What it adds

- About 250 static files (650 KB) under your project's secret trap path: a staff login page, two "leaked" env files, an ops runbook, a database dump, an API spec with about 150 internal calls, and 200 fake users that show up consistently across every listing, profile and the dump.
- Every link leads to a file that exists, so there is never a dead end. The password hashes are random and crack to nothing.
- `Disallow` lines for them in `robots.txt`.

Google and honest AI crawlers obey `Disallow` and never visit. Attack bots and AI agents read `robots.txt` looking for hidden paths, then work through the fake endpoints. Every request they make is under the trap path, so Veyl flags it.

The files are static. Nothing runs on your site and no real request is touched. The fake values unlock nothing and don't look like any real provider's keys, so secret scanners ignore them. Re-running the command changes nothing.

If your `robots.txt` comes from code (`app/robots.ts`), the command prints the lines to add there instead of editing it.
