# DNS End-to-End Check

Find out whether your DNS really works, or only remembers old answers.

`dns-e2e-check` is a single Python script. It asks your DNS resolver for names it has almost certainly never been asked for, so the answers have to come from the internet and not from somebody's memory.

## Why a normal lookup proves little

Every time you open a website, something has to turn its name into an address. That is the job of a DNS resolver, usually in your router or at your internet provider. To save time, resolvers keep the answers they have already found, often for hours. So do your browser, your operating system and other devices along the way.

That memory (the "cache") gets in the way when you test. You look up a well-known site, get an address, and conclude that DNS works. But the answer may have been stored this morning, and the connection behind the resolver may have been broken since. The opposite happens too: you repair something, and an old stored failure makes it look broken still.

This tool avoids the question of who remembers what. It keeps its own collection of about 250,000 real domain names from the middle of a public ranking: not so popular that someone in your house has just visited them, not so obscure that most are gone. Each run takes a few that it has not used before and sends the questions straight to the resolver, past the caches of your browser and operating system.

## What you need

| Requirement | Details |
|---|---|
| Python | 3.6 or newer, judged from the language and library features the script uses. The tests have been run with 3.10 to 3.13. Nothing else has to be installed |
| System | Developed and tested on Linux. macOS should work but is untested. On Windows you always have to name the resolver with `--resolver`, and it is untested |
| Network | Internet access for `init`, which downloads the list of names, and permission to send DNS queries (UDP port 53) to the resolver |

No administrator rights are needed to run it.

## Install

Download the script and its checksum from the newest release:

```
curl -fLO https://github.com/RedBearAK/DNS-End-to-End-Check/releases/latest/download/dns-e2e-check
curl -fLO https://github.com/RedBearAK/DNS-End-to-End-Check/releases/latest/download/dns-e2e-check.sha256
```

Compare the two. This has to print `dns-e2e-check: OK`:

```
sha256sum -c dns-e2e-check.sha256
```

On a Mac, use this instead:

```
shasum -a 256 -c dns-e2e-check.sha256
```

The checksum shows that the download arrived undamaged. It does not prove who made the file.

Make it executable and put it where commands are found (this asks for your password):

```
chmod +x dns-e2e-check
sudo mkdir -p /usr/local/bin
sudo mv dns-e2e-check /usr/local/bin/
```

To update, do the same again with the newer release. Your collection of names is kept.

## First use

Build the collection of names once. This downloads the list, a file of some megabytes:

```
dns-e2e-check init
```

Then test, as often as you like:

```
dns-e2e-check
```

## Reading the result

A run looks like this. The names and times here are made up:

```
Resolver under test: 192.168.1.1   (from /etc/resolv.conf)
====================================================================
[control] resolver alive   NXDOMAIN      0.6 ms  OK
[control] full chain       NXDOMAIN     48.2 ms  OK  [AD]
--------------------------------------------------------------------
  garden-tools.example                   NOERROR     112.9 ms  OK
  old-bakery.example                     NXDOMAIN     95.3 ms  dead — retired
  city-library.example                   NOERROR     203.4 ms  OK  [AD]
  mail-only.example                      NOERROR      87.0 ms  NODATA (no A record)
  sailing-club.example                   NOERROR     154.7 ms  OK
====================================================================
passed 6   failed 0   retired 1
```

**The short version: `failed 0`, with `OK` on most of the names, means your DNS works all the way.**

The first line says which resolver was tested. The two controls come next:

- **resolver alive** asks for a name under `.invalid`, an ending that is reserved and never exists. The right answer is "no such name" (`NXDOMAIN`), and a resolver can give it by itself.
- **full chain** asks for a random name under `.com`. The right answer is again "no such name", but to know that, the resolver normally has to ask the servers in charge of `.com`.

If a control says `UNEXPECTED` with `NOERROR`, something is inventing addresses for names that do not exist. Some internet providers do this to show you a search page.

Then the names from the collection:

| You see | It means |
|---|---|
| `OK` | The name was looked up and has an address |
| `NODATA (no A record)` | The name exists but has no IPv4 address. The lookup worked |
| `dead — retired` | The name no longer exists. Domains do expire, so one now and then is normal. It is never used again and does not count as a failure |
| `SLOW (resolved …)` | The first try took too long and the second one worked. Not a failure |
| `NO ANSWER` | No answer, even after trying again |
| `RESOLVER PROBLEM` | The resolver answered, but with an error such as `SERVFAIL` or `REFUSED`, or with an answer that cannot be read (`MALFORMED`) |

`[AD]` means the resolver says it verified the answer with DNSSEC, a system of signatures. Many domains are not signed, so its absence is normal. The time is how long the answer took: tens to hundreds of milliseconds are usual for a name nobody has asked for lately.

One failed name among several good ones usually means that domain has a problem of its own. Run it again. If most names fail in every run, the resolver or its connection has the problem.

If every name is `dead — retired`, do not trust the result, even though it says `failed 0`: the resolver is probably answering "no such name" to everything.

With a resolver that does not answer at all, a run takes about two minutes, because each question is given 10 seconds and each name is tried twice. `--timeout 2` makes that shorter.

## If it says "local stub"

Many Linux systems run a small helper on your own computer, at an address such as `127.0.0.53`, which passes questions on. The tool then warns that it is testing that helper. To test the resolver in your router, give its address. On Linux this shows it, after the word `via`:

```
ip route show default
```

Then, with that address in place of `192.168.1.1`:

```
dns-e2e-check --resolver 192.168.1.1
```

## Commands and options

| Command | What it does |
|---|---|
| `dns-e2e-check init` | Downloads the list and builds the collection. With `--force` it builds a new one in place of the old |
| `dns-e2e-check run` | One test. This is what happens when you give no command |
| `dns-e2e-check stats` | Shows how many names are left, how many were dead, and the last five runs |
| `dns-e2e-check reset` | Marks all names as unused again, except the dead ones |

| Option | What it does |
|---|---|
| `--resolver ADDRESS` | The resolver to test. Without it, the first one in `/etc/resolv.conf` |
| `--count N` | How many names to test in a run (5) |
| `--timeout SECONDS` | How long to wait for each answer (10). Raise it on a slow connection |
| `--retries N` | How often to ask again after no answer (1) |
| `--db FILE` | Another file for the collection |
| `--force` | With `init`: replace an existing collection |
| `--version` | Shows the version |

For use in scripts, the exit status is 0 when nothing failed, 1 when something failed or the test could not be run, and 2 for an option it does not understand.

## Where it keeps its data

Everything is in one file in your home folder, `~/.dns-e2e-check.sqlite3`: the names, which have been used, and the results of past runs. Nothing is sent anywhere apart from the download in `init` and the DNS questions themselves. When all names have been used, it says so and starts over; at five names a run that takes about 50,000 runs.

To remove the tool, delete that file and the script:

```
rm ~/.dns-e2e-check.sqlite3
sudo rm /usr/local/bin/dns-e2e-check
```

## Where the names come from

The names are ranks 250,001 to 500,000 of the [Tranco list](https://tranco-list.eu/), a public ranking of the million most popular domains. The list is not part of this repository; `init` downloads it from there. They are other people's real domains, picked by rank alone. Looking up a name does not visit the site.

**[TO FILL IN BEFORE PUBLISHING: attribution of the Tranco list, in the wording its terms ask for]**

## Limits

- **The past is not known to it.** It knows which names it has asked for itself, not what others on your network looked up. That one of them asked for the same name shortly before is very unlikely, not impossible.
- **A resolver may stand behind another one.** If yours passes questions on to a large public resolver, that one may have an answer in its cache. The test then shows that the way to it works.
- **Your router may answer in place of the resolver you name.** Some routers redirect all DNS traffic to themselves. `--resolver 9.9.9.9` is then answered by the router, and nothing in the answer shows it.
- **UDP only.** It does not test DNS over TCP, TLS or HTTPS. The resolver may use those itself for its own questions.
- **IPv4 only.** The resolver needs an IPv4 address, and the names are asked for their IPv4 addresses. If the first resolver in `/etc/resolv.conf` has an IPv6 address, every line shows an error; give an IPv4 address with `--resolver`.
- **Blocked names can look fine.** An ad-blocking resolver that answers with a stand-in address such as `0.0.0.0` gets an `OK` for that name.
- **A browser can go its own way.** Some browsers send their questions to a DNS service of their own, whatever your resolver does.

## Other tools

**[TO FILL IN BEFORE PUBLISHING, OR REMOVE THIS SECTION: comparison with other tools]**

## Running the tests

The tests need Python 3 and nothing beyond its standard library. They run the script against a stand-in resolver on `127.0.0.1` and a small list made for the purpose, in temporary folders. They send nothing to the internet and leave your own collection alone.

From the top of the repository:

```
python3 -m unittest discover -s tests
```

## License

GPL-3.0-or-later. See [LICENSE](LICENSE).
