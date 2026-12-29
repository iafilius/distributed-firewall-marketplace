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
The publication engine SHALL apply target-specific regex sanitization rules to redact proprietary corporate names, internal portal identifiers (such as "Developer Portal Marketplace" to "Developer Portal Marketplace"), internal compliance frameworks (such as "Zero-Trust" to "Zero-Trust"), replace internal IP subnets with RFC 5737 documentation ranges, and scrub internal communication handles across Markdown body text, YAML frontmatter, Mermaid `.mmd` sources, and `.svg` vector diagrams for all public-facing targets while preserving internal details for corporate targets.

#### Scenario: Public vs internal sanitization
- **WHEN** exporting a document to a public target
- **THEN** internal proprietary identifiers in prose, frontmatter image paths, Mermaid sources, and SVG diagrams are replaced with vendor-neutral terms, while internal target exports retain full corporate fidelity

### Requirement: Selective Asset Resolution and Bundling
The publication engine SHALL analyze each target's document set, extract all referenced diagram assets (`assets/*.svg`, `assets/*.jpg`), and copy only the necessary assets to the target repository's asset directory, ensuring exported repositories are self-contained and free of unreferenced files.

#### Scenario: Asset isolation
- **WHEN** a target repository contains 5 documents referencing 10 specific diagrams
- **THEN** only those 10 diagrams are bundled into the target's `assets/` folder, with relative image paths correctly preserved

### Requirement: Standalone Git Repository Scaffolding
For targets designated as `git-repository`, the publication engine SHALL generate a comprehensive `README.md`, scaffold proper folder structures (`docs/`, `assets/`, `scripts/`), create a `.gitignore`, initialize a clean standalone Git repository (`git init`), and create an initial commit.

#### Scenario: Git repo verification
- **WHEN** checking an exported target folder in `published/`
- **THEN** the folder is an independent, valid Git repository ready to be pushed to remote origins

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
- **THEN** the verification scan checks all exported public files for forbidden patterns (`Enterprise`, `Organization`, `\bNN\b`, `Developer Portal Marketplace`, `Zero-Trust`, `Financial Regulator`, `#secops-channel`) and fails with a non-zero exit code if any match is found
