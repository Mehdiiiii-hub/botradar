# Evaluation

Reproduce it:

```bash
curl -LO "https://raw.githubusercontent.com/elastic/examples/master/Common%20Data%20Formats/apache_logs/apache_logs"
python evaluation/evaluate.py apache_logs
python evaluation/rhythm.py
```

## The problem: nobody labels a log

To measure a detector you need to know the right answers. A real log does not have them, and a log made
by the author of the rules only proves that he agrees with himself.

One group of visitors is labelled for free: robots that sign their visits, such as Googlebot or a feed
reader. The script hides the user agent from the rules, judges every visit on behaviour, and then uses
the signatures to count what was found.

## The data

10,000 requests to a real blog, May 2015, published by Elastic. Every timestamp falls on minute :05 of
its hour. The hours look plausible but the rhythm inside them is not real, so the clues based on time
(rhythm, speed, duration) are off. The log has no JA4 either. What is left is what a visitor takes: pages,
images, referers, `robots.txt`.

## Signed robots found blind

| Visits of at least | Visits | Called robot | Robot or suspect |
|---|---|---|---|
| 1 page | 633 | 8 (1%) | 50 (8%) |
| 5 pages | 63 | 8 (13%) | 50 (79%) |
| 10 pages | 40 | 5 (12%) | 31 (78%) |
| 20 pages | 17 | 1 (6%) | 14 (82%) |

"Robot" stays rare because two independent clues are rarely available once time, handshake and name are
taken away. Most of these visits stop at "suspect", which is the honest answer with what is left.

**Missed, 13 visits:** ten by archive.org_bot, two by Tiny Tiny RSS, one by Googlebot. The first two never load an
image, but they send a referer, so the second clue never came. That Googlebot visit read 135 pages and did
fetch four images, which was enough to switch both clues off: a rule that asks for "not one image" is
fragile on long visits.

**The bias to keep in mind:** robots that sign are polite. Robots that hide may behave differently, and
this measure says nothing about them.

## Visits that claim to be browsers

43 visits of 5 pages or more, 19 flagged, from 9 addresses. They have no label, so I read them all.

- The 19 flagged visits never loaded an image or a style and never came from another page.
- Four of those addresses are neighbours, say they are Internet Explorer 9, and all read `robots.txt`.
- One "Firefox 2" asked for the same 10 articles 65 times.
- The 24 visits left alone load images and follow links, and their pages make sense in order. One is odd:
  19 different pages with a single image. I cannot tell what it is.

I found no flagged visit that looked like a person. That is weaker than it sounds: I read them after
the tool had pointed at them, and with the same ideas in mind.

## A find that was not planned

With all rules on, one address appears with seven browsers and a single page:

> its address used 7 different browsers and 7 of 7 never loaded an image

Its referers name an online pharmacy and two other sites that have nothing to do with the blog. It is referrer spam: the visits exist only to
leave links in the statistics of the site. The rule was written for scrapers and found something else.

## The rhythm threshold

`rhythm.py` compares simulated robots and readers. At the chosen line (dispersion 0.33, 15 pauses or more):

| Habit | Flagged |
|---|---|
| Waits 5 seconds, slow network | 100% |
| Waits 1 to 3 seconds | 88% |
| Waits 1 to 10 seconds | 24% |
| Simulated reader, usual (log-normal, sigma 1.0) | 2% |
| Simulated reader, steady (sigma 0.8) | 7% |

A robot with wide random waits mostly escapes this clue. That is why the clue is worth 30 points, too few to
make even a suspect alone. The readers are simulated: the table shows how the measure behaves, not how
people do. The next step is a log of real people who agreed to be recorded.

## What the evaluation changed

- A web app calling its API looked like a very fast reader. Those calls are no longer counted as pages.
- A PDF opened in a browser arrives in dozens of pieces per second. One PDF is now one click.
- "Do images live on this site?" was guessed from the number of visitors who load some, and failed on small
  logs. It is now read from the referers of the images.
