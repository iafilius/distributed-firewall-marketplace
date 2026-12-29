# publication-engine Specification

## Purpose
Provides an automated, configuration-driven multi-target publication engine that exports, sanitizes, and bundles master workspace documentation, diagrams, and code into dedicated standalone Git repositories and publishing formats.

## Requirements

### Requirement: Declarative Target Configuration
The publication engine SHALL support a declarative configuration dictionary defining multiple publication targets, target types (`git-repository`, `devto-article`, `medium-article`, `techdocs`), source document lists (including `universal_firewall_marketplace_whitepaper.md` as primary document for public targets), POC directory inclusions, sanitization rules, watermark profiles, and output destinations under the `published/` directory.

#### Scenario: Running publication exporter
- **WHEN** the user executes `python3 scripts/export_publications.py`
- **THEN** the engine reads the target definitions and executes all configured export tasks, including standalone Git repositories (with the universal whitepaper exported for public targets), Dev.to articles, and Medium.com publication packages

### Requirement: Automated Regex Sanitization and Redaction
The publication engine SHALL apply target-specific regex sanitization rules to redact proprietary corporate names, internal portal codenames, internal compliance acronyms, and internal on-call channel handles configured in the private sanitization blocklist, rewriting prose IP addresses strictly to RFC 5737 ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) while preserving coherent CIDR math in runnable PoC fixtures (`include_prose_ips=False`).

#### Scenario: Public vs internal sanitization
- **WHEN** exporting a document to a public target
- **THEN** internal proprietary identifiers in prose, frontmatter image paths, Mermaid sources, and SVG diagrams are replaced with vendor-neutral terms, while internal target exports retain full corporate fidelity

### Requirement: Selective Asset Resolution and Bundling
The publication engine SHALL analyze each target's document set, extract all referenced diagram assets (`assets/*.svg`, `assets/*.jpg`), and copy only the necessary assets to the target repository's asset directory, ensuring exported repositories are self-contained and free of unreferenced files.

#### Scenario: Asset isolation
- **WHEN** a target repository contains 5 documents referencing 10 specific diagrams
- **THEN** only those 10 diagrams are bundled into the target's `assets/` folder, with relative image paths correctly preserved

### Requirement: Incremental Git Repository Export & Dry-Run
For targets designated as `git-repository`, the publication engine SHALL preserve existing `.git` history and remotes when re-exporting (removing only non-`.git` entries and committing incrementally on diff), support `--dry-run` and `--target` CLI flags, and bundle `docs/architecture/`, schemas, policies, OpenSpec specs, tests, and CI when `include_architecture_suite` is enabled.

#### Scenario: Incremental re-export preserving GitHub remote
- **WHEN** `python3 scripts/export_publications.py` runs against an exported repository that already has `.git` and an `origin` remote
- **THEN** the exporter preserves `.git` history and remotes, commits only actual working-tree diffs, and passes `--dry-run` without modifying files

### Requirement: Executive Landing Page & Clean Public Visual Overrides
For public `git-repository` and article targets, the publication engine SHALL prefer clean vendor-neutral raster overrides from `docs/assets_public/` over private workspace images and generate a curated executive `README.md` featuring a pure-vector hero banner (`docs/architecture/assets/hero_banner.svg`), live status badges, and role-based quick navigation.

#### Scenario: Clean public override precedence
- **WHEN** exporting a public target referencing a diagram that has a clean override in `docs/assets_public/`
- **THEN** the exporter bundles the clean EXIF-free override from `docs/assets_public/` and generates the executive `README.md` with curated document titles

### Requirement: Consolidated Blog Post Article Generation
For targets designated as `devto-article`, the publication engine SHALL synthesize multiple source documents into a single long-form markdown file prepended with standard Dev.to YAML frontmatter (`title`, `published`, `tags`, `cover_image`, `description`).

#### Scenario: Dev.to article export
- **WHEN** exporting a Dev.to article target
- **THEN** a single consolidated `.md` file with valid YAML frontmatter is generated in `published/devto-posts/`

### Requirement: Generic Public Watermark Isolation
The watermarking pipeline SHALL generate public-facing `.jpg` diagram assets from clean unwatermarked originals using a generic author watermark (`© 2026 Arjan Filius • Distributed Firewall Architecture`) without any corporate or organizational identifier in the image pixels.

#### Scenario: Public asset watermark generation
- **WHEN** the watermarking utility processes diagram images for public repositories and Medium articles
- **THEN** each exported `.jpg` in public targets contains only the generic author watermark and corner stamp, with zero corporate references burned into the image

### Requirement: Runnable POC Bundling for Public Repositories
For `git-repository` targets configured with `include_poc`, the publication engine SHALL copy the runnable multi-vendor POC codebase (`poc/aerleon_multivendor/`) into the exported repository while excluding bytecode caches (`__pycache__`, `*.pyc`) and applying public sanitization rules.

#### Scenario: Exporting runnable POC to public repository
- **WHEN** exporting `public-distributed-firewall-marketplace`
- **THEN** the resulting Git repository contains a clean, runnable `poc/aerleon_multivendor/` directory verified to execute without internal dependencies or corporate strings

### Requirement: Medium.com Launch Package Generation
For targets designated as `medium-article`, the publication engine SHALL generate a Medium.com publication bundle in `published/medium-posts/` containing a narrative Markdown article, a copy-paste-ready HTML document (`medium_article_ready.html`), and a companion LinkedIn launch guide (`linkedin_post_and_guide.md`).

#### Scenario: Generating Medium.com ready HTML and Markdown
- **WHEN** the publication engine runs a `medium-article` target
- **THEN** `medium_distributed_firewall_marketplace.md`, `medium_article_ready.html` (with ASCII matrices and GitHub raw image links), and `linkedin_post_and_guide.md` are created in `published/medium-posts/`

### Requirement: Automated Zero-Leak Public Verification
The publication engine SHALL execute a post-export verification check across all public output directories (`published/public-*`, `published/medium-posts/`, `published/devto-posts/`) to assert that zero corporate or internal identifiers exist in any exported file.

#### Scenario: Post-export zero-leak assertion
- **WHEN** `scripts/export_publications.py` completes exporting public targets
- **THEN** the verification scan checks all exported public files against the private sanitization blocklist (covering proprietary corporate names, internal portal codenames, internal compliance acronyms, regulatory identifiers, and internal on-call channel handles) and fails with a non-zero exit code if any match is found
