# SQL Injection Demo and Defenses

This is my CS 499 Category Three artifact, enhanced from the SQL injection program I first wrote in CS 405. It runs against an in-memory SQLite database and shows how a simple tautology like `or 1=1` can pull back every user, then shows three layers of defense against it.

## What I changed

The original program only demonstrated the attack. For this version I added a pattern filter that rejects common injection techniques (tautologies, comments, stacked statements, and UNION SELECT), a parameterized query that treats user input as data instead of SQL, and Argon2id password hashing through libsodium so no plain-text passwords are stored. I also fixed a few bugs in the original, including an unsigned comparison that always evaluated true and places where a NULL value could crash the program. The pattern filter is only a backup, and the parameterized query is the real fix.

## Building it

The project needs SQLite3 and libsodium. SQLite is included as `sqlite3.c` and `sqlite3.h`. I installed libsodium with vcpkg (`vcpkg install libsodium:x64-windows` followed by `vcpkg integrate install`) and built in Visual Studio with the Debug x64 configuration.

## Running it

When the program runs, it builds the USERS table, runs normal queries, attempts five injected queries that the filter should reject, and then tries the same hostile input against the parameterized query, which returns nothing. It finishes with login checks and a set of self tests. Every self test prints PASS or FAIL, and the program returns a non-zero exit code if any of them fail.

## Dependencies

- **SQLite**: vendored (`sqlite3.c`, `sqlite3.h` in the repo root). No setup.
- **libsodium**: required. Install with vcpkg:
      vcpkg install libsodium:x64-windows
      vcpkg integrate install
  Then open `SQLInjectiontwo.sln` in Visual Studio 2022 and build x64/Debug.

Build verified with Visual Studio 2022 (v143), x64/Debug.
Run the exe and confirm `All self tests passed.` and exit code 0.