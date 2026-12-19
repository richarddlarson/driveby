# 00 — Provenance: Project Brief

This is the brief that started the DriveBy project, as the owner gave it on kick-off day. The quoted
passage is the owner's own words, unedited (including spelling). It is the record of where the
design came from. **Do not edit it.** Later decisions refine or override it, and they are recorded
in the other spec documents; the owner's answers to the kick-off questions are in
`02-decisions.md` (D-009 to D-015).

- **Date:** 2026-12-18
- **Author:** Project owner (Rich)

---

## The brief

> We're about to build a small internet server app called "DriveBy" that doesn't serve anything.  Rather
> when it is opened to one or more ports, it listens for all the types of traffic requests coming into
> those ports and records all of them in as much detail as possible. Not just normal httpd type logs, but
> full detail per request. It is effectively a honeypot waiting for traffic and then reporting on that
> traffic.  It then has a background process that runs at regular intervals and interprets that request
> log by using all known free open-source internet traffic characterization patterns, ip address to
> location lists, attack vector lists, etc. to generate static reports in html format that tell the tale
> of that traffic. Which types of traffic were recieved in what volumes from which locations in the world
> and what types of attacks, data-collection bot traffic, and other requests, both generic and
> interesting were recieved during the time since the last report. All log data is stored in a folder
> schema that allows for the reports to be generated at different time intervals from 5 minutes on up to
> the total time the data has been collected on that machine, in logical increments (5, 15, 30 minutes,
> N hours, N days, N weeks, or N months. etc.).  The app run in whatever stack is linux compatible and is
> known to be the most secure from known vulnerabilities and should be as protected as possible from
> allowing bad inputs to break it or allow for RCEs.  While nothing is absolutely immune, let's write the
> code using all possible protections that make sense.  Ultimately the internet-facing portion of the app
> that opens the port(s) and writes the logs should do nothing more than that.  The report generation
> process can be handled by a separate CLI app that is part of the whole package. Consider making this a
> monorepo to handle both parts as separate apps so that the reporting tool can be written in a separate
> language/stack if it helps make the report processing easier, as we will want to have it generating
> really nice HTML based reports with all the visual an interactive bells and whistles that modern
> websites can provide to make our reports useful and beautiful. Go ahead and ask me any questions you
> deem necessary to get the initial designs and functionality in place. I'm sure I am forgetting a lot
> of functional and non-functional requirements.  Also, I have created an empty github repository in my
> github account, the repo is: https://github.com/richarddlarson/driveby.
