# DNS End-to-End Check

Test your DNS by looking up a few real website names that probably nobody near you has looked up lately.

DNS is what turns a name like `example.com` into the address your computer connects to. Names that were looked up before are often remembered for a while, by your computer, your router or your internet provider. So when a website you use every day is found, that may only show that something remembered the answer. This tool picks names that are probably not remembered, looks them up, and shows you what happened. You get a few results to look at, not a diagnosis.

```
Resolver under test: '192.168.1.1'   (from '/etc/resolv.conf')
====================================================================
[control] resolver alive   NXDOMAIN      0.6 ms  OK
[control] full chain       NXDOMAIN     48.2 ms  OK  [AD]
--------------------------------------------------------------------
  garden-tools.example                   NOERROR     112.9 ms  OK
  old-bakery.example                     NXDOMAIN     95.3 ms  does not exist
  city-library.example                   NOERROR     203.4 ms  OK  [AD]
  mail-only.example                      NOERROR      87.0 ms  NODATA (no A record)
  sailing-club.example                   NOERROR     154.7 ms  OK
====================================================================
passed 6   failed 0   retired 1
```

The names and times in this example are made up. What the lines mean is explained [further down](#reading-a-run).

## Get it

You need Linux or a similar system, with Python 3, which most Linux systems already have. Download the program and the small file that goes with it:

```
curl -fLO https://github.com/RedBearAK/DNS-End-to-End-Check/releases/download/20261222.0/dns-e2e-check
curl -fLO https://github.com/RedBearAK/DNS-End-to-End-Check/releases/download/20261222.0/dns-e2e-check.sha256
```

Check that the download arrived undamaged. This has to print `dns-e2e-check: OK`:

```
sha256sum -c dns-e2e-check.sha256
```

(On a Mac: `shasum -a 256 -c dns-e2e-check.sha256`)

Put it where your system finds commands. This asks for your password:

```
chmod +x dns-e2e-check
sudo mkdir -p /usr/local/bin
sudo mv dns-e2e-check /usr/local/bin/
```

## Use it

```
dns-e2e-check
```

The first time, it has no names yet. It tells you where it would download a list of names from, how large the download is and where the names would be kept, and asks whether to go ahead. Type `y` and press Enter. After that, the same command does one test each time, with other names.

To see how many names are left and how the last runs went:

```
dns-e2e-check stats
```

## Reading a run

The program that answers DNS questions for your computer is called a resolver. It is usually in your router or at your internet provider. The output shows what the resolver said.

In the example at the top, the resolver answered every question, found four of the five real names, and said that the fifth is gone. The times are what you would expect for names that had to be fetched. Each line is one observation. Look at them together, and run it again if something looks odd: the next run asks for other names.

The first line says which resolver was asked. The two controls come next:

- **resolver alive** asks for a name under `.invalid`, an ending that is reserved and never exists. The expected answer is "no such name" (`NXDOMAIN`), and a resolver can give it by itself.
- **full chain** asks for a random name under `.com`. The expected answer is again "no such name". Nobody has asked for that name before, so the resolver nearly always has to go the whole way to the servers in charge of `.com`.

`UNEXPECTED` means a control got some other answer, or none. The list of failures at the end of the output says which. With `NOERROR`, something along the way is giving out answers for names that do not exist. Some internet providers do this to show you a search page.

Then the names from the collection:

| You see | What came back |
|---|---|
| `OK` | An address for the name |
| `NODATA (…)` | The name exists, but no IPv4 address came with the answer: none at all (`no A record`), only a pointer to another name (`alias only, no address`), or only records of other kinds. Not a failure |
| `does not exist` | The resolver says there is no such name. Domains do expire, so one now and then is normal. The name is retired (never used again) and does not count as a failure, as long as another name in the same run was found, before it or after it (a `BLOCKED?` name does not count as found) |
| `BLOCKED? 0.0.0.0` | An address that no website elsewhere can have: `0.0.0.0`, or one that starts with `127.`. It counts neither as passed nor as failed |
| `SLOW (resolved …)` | Nothing on the first try in the time allowed, an answer on a later one. Not a failure |
| `truncated, not judged (over TCP: …)` | An answer too big for one packet of the usual kind (UDP), which arrived cut short. The tool then asked once more over TCP, which has room for long answers, and that did not work either, for the reason given. It counts neither as passed nor as failed |
| `NO ANSWER` | Nothing, even after trying again |
| `ERROR ANSWER` | An error such as `SERVFAIL` or `REFUSED`, or an answer that cannot be read (`MALFORMED`). The cause can be the resolver, something behind it (its upstream), or the domain's own servers |
| `could not be sent` | Your computer could not send the question (`NOT SENT`), for example because it has no network connection |
| `nothing answers DNS there` | Your computer was told that nothing is listening for DNS questions at the resolver's address (`NO SERVER`) |
| `the wait was cut off` | The question was sent, and then the system reported a network error instead of an answer (`CUT OFF`) |

`[AD]` means the resolver says it checked the answer with DNSSEC, a system of signatures. Many domains are not signed, so its absence is normal. `[TCP]` means the answer was too big for UDP and was fetched over TCP; it counts like any other, and its time covers both questions. The time is how long the answer took: tens to hundreds of milliseconds are usual for a name nobody has asked for lately, and a few milliseconds suggest that the answer came out of a cache.

Resolvers that block advertising or harmful sites often answer with such a stand-in address, which is what `BLOCKED?` is about. The question mark is there because the owner of a name can also have set that address. Such names are counted by themselves at the end of the last line (`blocked?: 1`), and they are not retired.

A name that is too long for its column is cut, and ends in `...`.

The last line counts the lines above it. One failed name among several good ones is often a matter of that domain alone. The same kind of failure for most names, in run after run, points to the resolver or what is behind it.

If the resolver says of every single name that it does not exist, the run counts as a failure and no name is retired, because it is probably giving that answer to everything. With `--count 1` this also happens when the one name drawn really is gone.

When an answer takes longer than about 2 seconds, a line says what the tool is waiting for, and it is repeated every 5 seconds (for a question asked again over TCP it says `once more, over TCP`):

```
  ... waiting for resolver '192.168.1.1' to answer for 'garden-tools.example': try 1 of 2, 2 s so far, this try ends after 10 s and another one follows
```

With a resolver that does not answer at all, a run takes about two minutes, because each question is given 10 seconds and each name is tried twice. `--timeout 2` makes that shorter. You can stop a run at any time with Ctrl+C. Each name is recorded as soon as its result is known (as used, as gone, or, without a usable answer, as one to ask for again), before its line is printed and before the next name is asked for. So the names with a line in the output are recorded when a run is stopped. The name being waited for stays as it was and may come up again. The run itself is counted at its end, together with its `passed` line: stopped before that, it is not counted. The same holds when it is stopped by a signal that ends a program in the ordinary way (`SIGTERM`, or the `SIGHUP` of a closed terminal window). After an error, a kill that cannot be caught (`kill -9`) or a power loss, the names recorded until then stay recorded too.

Before the first question, a run checks that it can write to its database, and stops with a message if it cannot. When another program holds the database, any command waits for it, for up to 5 seconds. After half a second a line says so and names the file. You can stop a run with Ctrl+C during that wait too.

## Why it picks unusual names

Every time you open a website, something has to turn its name into an address. That is the job of a DNS resolver, usually in your router or at your internet provider. To save time, resolvers keep the answers they have already found, often for hours. So do your browser, your operating system and other devices along the way.

That memory (the "cache") gets in the way when you test. You look up a well-known site and get an address, but the answer may have been stored this morning, and the connection behind the resolver may have been broken since. The opposite happens too: you repair something, and an old stored failure is still being handed out.

This tool keeps its own collection of about 250,000 real domain names from the middle of a public ranking: not so popular that someone in your house is likely to have just visited them, not so obscure that most are gone. The questions go straight to the resolver, past the caches of your browser and operating system.

Several names are asked in each run, because any one of them might happen to be in a cache somewhere along the way. It is unlikely that all of them are. A name that has been used is not used again until every other name in the collection has had its turn, unless you ask for that with `reset` or build a new collection. One that got no usable answer may come up again sooner.

## Requirements

| Requirement | Details |
|---|---|
| Python | 3.6 or newer, judged from the language and library features the script uses. The tests have been run with 3.10 to 3.13. Nothing else has to be installed |
| System | Written for Linux and other Unix-like systems (macOS and FreeBSD not yet tried). On Windows it is meant to be run inside WSL |
| Network | Internet access for `init`, which downloads the list of names, and permission to send DNS queries to the resolver (UDP port 53, and TCP port 53 for the answers that are too big for UDP) |

No administrator rights are needed to run it.

The checksum file comes with each release. It shows that the download arrived undamaged, not who made it. To update, download and move the newer release into place in the same way. Your collection of names is kept.

In a script, build the collection of names beforehand, because the question about the download is only asked at a terminal:

```
dns-e2e-check init
```

One download lasts for years of runs, so you will seldom need `init` again.

## When the resolver is on your own computer

Many Linux systems run a small resolver on the computer itself, at an address such as `127.0.0.53`, which passes questions on. Asking it is a real test, since it is what the programs on your computer use. A note says so, and where the system keeps a list of the resolvers behind it (systemd-resolved does), the note names them and shows the command that asks the first of them directly:

```
Note: '127.0.0.53' is a resolver on this computer. Asking it is a real test: it is
what the programs on this computer use. The resolvers behind it, from
'/run/systemd/resolve/resolv.conf':
  '192.168.1.1', '192.168.1.2'
To ask the first of them directly:
  /usr/local/bin/dns-e2e-check --resolver 192.168.1.1
```

Comparing the two runs shows whether a difference lies in the small resolver or behind it.

## Commands and options

| Command | What it does |
|---|---|
| `dns-e2e-check init` | Downloads the list and builds the collection. With `--force` it builds a new one in place of the old. If the new list cannot be fetched, is damaged or has no usable names, the old collection is kept. Rows of the list without a usable name are skipped, and it says how many |
| `dns-e2e-check run` | One run. This is what happens when you give no command |
| `dns-e2e-check stats` | Shows the date of the list, how many names are left, how many were dead, and the last five runs |
| `dns-e2e-check reset` | Marks all names as unused again, except the dead ones |

| Option | What it does |
|---|---|
| `--resolver ADDRESS` | The resolver to ask: an IPv4 address, an IPv6 address (`fe80::1%eth0` for one that needs its network interface named), or a host name. Without it, the first one in `/etc/resolv.conf` |
| `--count N` | How many names to ask for in a run, from 0 to 250000 (5). With 0, only the two controls run |
| `--timeout SECONDS` | How long to wait for each answer, from 0.1 to 3600 (10). Raise it on a slow connection |
| `--retries N` | How often to ask again after no answer, from 0 to 20 (1) |
| `--db PATH` | Another file for the collection. `init --db PATH` creates it, in a folder that has to exist. A database that belongs to another program is refused and left as it is |
| `--force` | With `init`: replace an existing collection |
| `--version` | Shows the version |

For use in scripts, the exit status is:

| Status | Meaning |
|---|---|
| 0 | The command did its work, and in a run nothing failed |
| 1 | Something failed in a run, or the command could not do its work: for example no collection of names yet, a `--db` folder that does not exist, a database that cannot be written, a download that did not work, or output that could not be written |
| 2 | The command line was refused: an unknown command or option, or a value that cannot be used, such as a `--resolver` that is no address and no known host name |
| 130 | Stopped with Ctrl+C |
| 143, 129 | A run was stopped by `SIGTERM` or `SIGHUP` |

## Where it keeps its data

Everything is in one file, `~/.local/share/dns-e2e-check/corpus.sqlite3`: the names, which have been used, and the results of past runs. If the variable `XDG_DATA_HOME` holds an absolute path, the folder `dns-e2e-check` is made there instead. `dns-e2e-check stats` shows the exact place.

The download in `init` names this program and its version to the server (`dns-e2e-check/` and the version, as its user agent). Apart from that download and the DNS questions themselves, nothing is sent anywhere. When all names have been used, it says so and starts over. At five names a run, that takes about 50,000 runs.

To remove the tool, delete its folder and the script:

```
rm -r ~/.local/share/dns-e2e-check
sudo rm /usr/local/bin/dns-e2e-check
```

### If you used a copy from before the first release

Those copies kept their data in `~/.dns-e2e-check.sqlite3`. That file is no longer read and can be deleted. `dns-e2e-check init` makes the new one.

## Where the names come from

The names are ranks 250,001 to 500,000 of the Tranco list (https://tranco-list.eu/), a public ranking of a million popular domains. `init` downloads the list to your own computer. It is not shipped with this project. The names are other people's real domains, picked by rank alone. Looking up a name does not visit the site.

The authors of the list ask that their publication be cited:

> Victor Le Pochat, Tom Van Goethem, Samaneh Tajalizadehkhoob, Maciej Korczyński and Wouter Joosen, "Tranco: A Research-Oriented Top Sites Ranking Hardened Against Manipulation", Network and Distributed System Security Symposium (NDSS) 2019, https://doi.org/10.14722/ndss.2019.23386

## Limits

- **It cannot see into a cache.** It knows which names it has asked for itself, not what others on your network looked up. That one of them asked for the same name shortly before is unlikely, not impossible.
- **A resolver may stand behind another one.** If yours passes questions on to a large public resolver, many other people share that one's cache. A name from the middle of the list is probably not in it, but that is not certain, which is why a run asks for several. The random `.com` control is the lookup that nearly always goes the whole way.
- **Your router may answer in place of the resolver you name.** Some routers redirect all DNS traffic to themselves. `--resolver 9.9.9.9` is then answered by the router, and nothing in the answer shows it.
- **UDP first, TCP only when needed.** It asks over TCP only for an answer that was too big for one UDP packet, and only once. It never asks over TLS or HTTPS, though the resolver may use those itself for its own questions.
- **It asks for IPv4 addresses only.** The resolver itself may have an IPv4 or an IPv6 address, but the names are not asked for their IPv6 addresses.
- **Blocked names can look fine.** A resolver that answers with `0.0.0.0` or an address starting with `127.` gets a `BLOCKED?` for that name. One that answers with the address of a page of its own gets an `OK`.
- **Blocked names can look gone.** Some filtering resolvers answer "does not exist" for a name they block. It then looks like an expired one, and is retired from the collection when another name in the same run resolved.
- **A browser can go its own way.** Some browsers send their questions to a DNS service of their own, whatever your resolver does.

## Other tools

Getting past a cache with a random label in front of a known domain is common. What this tool does differently is the choice of names: real, rarely asked for, from many unrelated zones (each with servers of its own), and different in each run.

We found no other tool that combines these: names that are unlikely to be cached, no early reuse of a name, two controls, and a short readable result (searched December 2026). These come near it, or do something related:

- **dnsdiag** (`--cache-miss`), **flamethrower** and browser checks such as **dnscheck.tools**, which test names under their own zone, use random labels.
- **dnsbulktest** from PowerDNS, given a slice of the same list, sends real, rarely asked names and reports counts and timings.
- **Benchmarks** in the style of GRC's DNS Benchmark force uncached lookups to rank resolvers by speed.
- **rust-dns-benchmark** asks for a fixed set of 50 real names chosen to be uncached, the same in every run.
- **NAMEinator** asks for random real names from a list of the most popular sites.
- **network-doctor** gives a plain-language check of one name that you choose.
- **resolvr** checks the system resolver with a fixed set of popular names and compares it with a reference resolver.

## Running the tests

The tests need Python 3 and nothing beyond its standard library, and a system with pseudo-terminals, such as Linux. They run the script against a stand-in resolver on `127.0.0.1` and a small list made for the purpose, in temporary folders. They send nothing to the internet and leave your own collection alone.

From the top of the repository:

```
python3 -m unittest discover -s tests
```

## License

GPL-3.0-or-later. See [LICENSE](LICENSE).
