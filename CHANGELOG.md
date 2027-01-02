# Changelog

## Unreleased

- Every story has its own page: what happened, the articles, hunts, public queries that fit, commands, file and package names, addresses, and where to start when there is no query yet.
- Today opens with a story from today or yesterday. An older one leads only when nothing recent gives you something to hunt for.
- On Today, the stories of the day are cards with a color and a sign for each subject, and the week in short is a board of blocks.
- Hunts from HEARTH have a short title. Before, some filled a whole phone screen.
- Commands that an article gives its readers to check their own systems are shown as checks. Before, some of them counted as attacker commands.
- Feeds are read more often, and Today says when that last happened, in your own time. A new list shows everything published that day.
- All news by subject: two weeks of exploited flaws, breaches, campaigns, arrests and research on one page, with a search.
- 33 more publishers, 10 of them newspapers. Of a newspaper, HuntDeck shows only the headline, the start of the teaser and a link.
- Articles about one event are one story, also when they name no flaw.
- Today says who was hit.
- A page with every attacker command that no public Sigma rule matches, by program, with its age and the nearest rule.
- A new design. The answer takes the command apart, with each part beside its explanation, and the color of the verdict fills the page. Navigation is a hand of cards at the lower edge.
- The home page is now Today: the threat stories of the last seven days, sorted by what a defender can act on, with commands to search for. This week has the same on one page.
- All useful articles are kept. Before, an article without a command was dropped.
- Flaws that CISA lists as exploited have their own section, and stories about them rank first.
- The alert, log, decoder and browser extension pages left the menu. They still work at their addresses.
- Every report and command page has a hunt that HuntDeck wrote and tested, in KQL, Sigma, Splunk and ES|QL. It says how many normal commands the hunt also finds.
- Addresses and hashes: what recent reports name as hostile, on one page, ready to copy as one query.
- What attackers do now: the techniques in recent reports, compared with the weeks before, with a layer for ATT&CK Navigator.
- Report pages show the CISA list, the EPSS forecast and connected reports, with the evidence for each connection. The whole page can be copied as text.
- An RSS feed with the queries inside, `api/today.json` and `llms.txt`.
- Pages for groups, malware and tools: their reports, one hunt for what the attackers ran, and the ATT&CK techniques without a public rule.
- Build a hunt: choose from all tested hunts by name, platform, age and gap, and copy them as one query.
- The last seven days in five lines, to copy for a team, and a page for each finished week.
- New rules from Sigma, Elastic and Splunk on the week page, and a feed with hunts for each area.
- Hunts for files that belong to Windows and for registry keys that programs write all day are gone.
- Every address that an attacker used is defanged in every page, feed and file. Lists of commands are copied as comments.
- Feeds can only bring articles from their publisher's own site, and the reader checks redirects and size.
- Five more sources: Group-IB, Rapid7, Proofpoint, Socket and AhnLab.
- The light theme is frosted glass over soft color. It now also works in browsers that force pages into dark mode.

## 2.0.1

- An alert that names the parent program without its folder now uses it.
- The site moved to huntdeck.tech, and the repository to a new account.
- The README says plainly what HuntDeck will not do.

## 2.0.0

### Added

- A measured picture of normal Windows. Answers now say how many of seven clean machines ran the same command, and notice system programs in the wrong folder, with an unusual parent or with options that nobody else used.
- Investigations. Open an export with many events and see a process tree with the ordinary parts folded away, one overall answer and one note for the ticket.
- A public [accuracy page](https://huntdeck.tech/accuracy/), measured on machines and reports that the answer has not seen. CI fails when a number passes its limit.
- `huntdeck triage` for the command line, with JSON output and exit code 3 for a serious result.
- `huntdeck serve`, the site and an API on your own computer, for playbooks and closed networks.
- A download that needs only Node, and a container image.
- A blog with a new kind of article, which compares one program on clean machines and in break-ins.

### Changed

- "Check my logs" leaves out ordinary Windows activity from the list of rare commands.
- A rare option that normal machines use too no longer counts as a warning sign.

## 1.0.0

- The first version: a daily check of public threat reports against public Sigma rules, with KQL, hunts, log checks and alert triage.
