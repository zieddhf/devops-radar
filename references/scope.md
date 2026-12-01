# Coverage scope

> What DevOps Radar covers, who it is for, and what it deliberately leaves out.

## Audience

DevOps Radar is written for a general technical audience working with cloud
infrastructure: DevOps engineers, SREs, platform engineers, DevSecOps
practitioners, and system administrators. Readers are assumed to be comfortable
with Linux, containers, CI/CD, infrastructure as code, and production
operations. No reader-specific profile, employer, location, or career situation
is used to rank stories.

## Coverage

The digest covers technology and operations only:

- **Cloud-native platforms:** Kubernetes, containers, service mesh, ingress,
  Gateway API, GitOps, and platform engineering.
- **Infrastructure as code and automation:** Terraform, OpenTofu, Ansible,
  Pulumi, configuration management, and CI/CD.
- **Observability and reliability:** Prometheus, Grafana, Loki, OpenTelemetry,
  incident response, SRE practice, and postmortems with engineering lessons.
- **Cloud providers:** AWS, Azure, Google Cloud, DigitalOcean, OVHcloud, and
  Cloudflare, when a change affects infrastructure, security, availability, or
  upgrade paths.
- **Operating systems and networking:** Linux kernel, Ubuntu, Debian, DNS, TLS,
  HTTP, nginx, Caddy, Traefik, and edge networking.
- **Data stores and self-hosting:** PostgreSQL, MySQL, Redis, self-hosted
  Supabase, and mail infrastructure.
- **Security:** CVEs, advisories, actively exploited vulnerabilities, supply
  chain security, SBOM, SLSA, Sigstore, and regulatory deadlines that change
  engineering requirements.
- **Ecosystem:** CNCF, open-source governance, licensing, major outages, and
  industry shifts that affect infrastructure choices.

## Explicitly out of scope

- Job postings, salaries, hiring, layoffs, career advice, visas, and relocation.
- Consumer gadgets, gaming, crypto/Web3, celebrity news, and entertainment.
- Unverified rumors, pure vendor marketing, and announcements without shipped
  code or a primary source.
- Personal recommendations framed around a named individual's CV, employer, or
  career plans.

## Editorial tests

Every item should pass these checks:

1. **Is it real?** A dated primary source confirms it: release notes, changelog,
   advisory, official blog, or status page.
2. **Does it matter operationally?** It changes what teams run, patch, migrate,
   monitor, or design.
3. **Is it current?** It belongs to the edition window, unless explicitly marked
   as background context.
4. **Is it distinct?** It is not a duplicate of a recent edition or another item
   in the same edition.
5. **Is the language neutral?** No second-person career framing, no "for you"
   analysis, and no unstated assumptions about the reader's stack.

## Ranking

1. **Act now:** exploited vulnerabilities, critical advisories, EOL deadlines,
   breaking changes, and major outages.
2. **Platform, cloud and tooling:** releases, patches, deprecations, and cloud
   changes in widely used infrastructure.
3. **Ecosystem and industry:** CNCF, open-source governance, cloud strategy, and
   security industry news with engineering impact.
4. **Worth watching:** early signals, previews, and background context that are
   useful but not yet actionable.

Community posts may appear only in a short "Community pulse" section and are
always treated as leads, not evidence.
