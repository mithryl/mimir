<p align="center">
  <img src="assets/mimir-logo.png" alt="Mimir" width="320" />
</p>

<h1 align="center">Mimir</h1>

Mimir is an audit skill for Claude Code. Use it to check your development environment or review one application’s source code. Reports group findings by severity and explain how to address them.

For example, an environment audit can flag a Node project that has no lockfile. A performance review can point to a component that fetches the same data on every render.

## Quick start

Install the skill with Git. The environment checks require Python 3.

```sh
git clone https://github.com/mithryl/mimir.git ~/.claude/skills/mimir
```

Open Claude Code in your project and choose a command.

| Command | What it does |
| --- | --- |
| `/mimir` | Walk through setup on first use, then run an environment audit. |
| `/mimir full` | Run the environment checks using your saved settings or the defaults. |
| `/mimir onboard` | Choose scan locations and configure the checks. |
| `/mimir security` | Review authentication, access control, input handling and other application security concerns. |
| `/mimir performance` | Look for slow rendering, large bundles, repeated requests and expensive database queries. |
| `/mimir ui` | Review layout, keyboard navigation, accessibility and form feedback. |

## Environment checks

The [Python scanner](scripts/mimir.py) runs nine checks. By default, repository discovery starts in your home directory. Set `scan_roots` to narrow the search.

| Check | What it looks for |
| --- | --- |
| `settings` | Broad permissions and directory access in Claude Code settings |
| `secrets` | Tracked environment files, credential patterns and gaps in ignore rules |
| `vercel` | Projects that combine scheduled jobs with SSO protection |
| `github` | Public GitHub repositories found locally that are absent from your exemption list |
| `supply` | Missing lockfiles and high or critical findings from `npm audit` |
| `cooldown` | Missing package age restrictions for dependency installs |
| `tamper` | Changes to Claude settings, instructions and skill files since a saved baseline |
| `skills` | Risky script patterns and unfamiliar Git remotes in installed skills |
| `rotation` | Environment files older than the configured threshold |

The account checks use the authenticated [GitHub CLI](https://cli.github.com) and [Vercel CLI](https://vercel.com/docs/cli). Missing or unauthenticated tools appear as informational findings. The dependency check uses npm when a project has a `package-lock.json`.

## App audits

Run a project command in the current directory or specify the project path in your request. Claude Code uses the [app checklists](reference/app_checks/) to review the source. The report goes in `~/.config/mimir/reports/`.

Review the findings, then choose which fixes to apply. Mimir puts approved edits on a `mimir/<mode>` branch with one commit per fix. You can inspect each diff before merging. Environment checks report recommendations without changing settings or accounts.

## Command line

Run the environment checks directly from a terminal or CI job.

```sh
python3 ~/.claude/skills/mimir/scripts/mimir.py --check all
python3 ~/.claude/skills/mimir/scripts/mimir.py --check all --json
python3 ~/.claude/skills/mimir/scripts/mimir.py --check secrets,supply --path .
```

Repeat `--path` to include more directories. It overrides `scan_roots` for checks that walk repositories. Machine settings and account checks keep their usual scope.

The JSON output includes the checks that ran and a list of findings. The scanner exits with status zero even when it finds issues. In CI, inspect the `findings` array to decide whether a build should pass.

### Track configuration changes

Review your current settings and installed skills before taking a snapshot.

```sh
python3 ~/.claude/skills/mimir/scripts/mimir.py --snapshot-baseline
```

This replaces the saved fingerprints in `baselines/claude_config_baseline.json`. Run `--check tamper` to compare the current files against that snapshot. Inspect unexpected differences before replacing the baseline.

## Configure

Save preferences in `~/.config/mimir/config.json` or point `MIMIR_CONFIG` to another file. This example limits repository discovery to two folders.

```json
{
  "scan_roots": ["~/projects", "~/work"],
  "max_walk_depth": 6,
  "env_rotation_days": 180,
  "extra_env_paths": [],
  "exempt_public_repos": ["example-org/public-library"],
  "extra_secret_patterns": [],
  "extra_skip_dirs": ["vendor"]
}
```

| Setting | Default and behavior |
| --- | --- |
| `scan_roots` | Start in the home directory. |
| `max_walk_depth` | Search up to six directory levels below each root. |
| `env_rotation_days` | Flag environment files last modified more than 180 days ago. |
| `extra_env_paths` | Include additional files in the age check. |
| `exempt_public_repos` | Exclude listed `owner/repository` pairs from visibility findings. |
| `extra_secret_patterns` | Add objects with `name`, `regex` and `severity` to the built-in patterns. |
| `extra_skip_dirs` | Skip matching directory names when scanning tracked files for secrets. |

## Reading a report

Start with **critical** and **high** findings. **Medium** and **low** findings identify work to schedule. **Info** entries describe context such as a skipped integration.

A secret scan reads selected tracked files in the working tree. It skips files over 2 MB and does not inspect Git history. Pattern matches in skills and changes to file fingerprints need human review. File age alone cannot tell you when a credential was last rotated.

## Extend Mimir

- To add an environment check, define a `check_<name>` function in [the scanner](scripts/mimir.py) and register it in `CHECKS`. Keep checks read-only and document the new command in [the skill guide](SKILL.md).
- Edit [secret patterns](reference/secret_patterns.json) or [skill risk patterns](reference/skill_risk_patterns.json) to change the bundled rules. The `trusted_remotes` list matches substrings in Git remote URLs.
- Edit the [application checklists](reference/app_checks/) to change what Claude Code reviews.

## License

[MIT](LICENSE)
