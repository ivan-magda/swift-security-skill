# Releasing Swift Security Expert

Keep numeric tags without a v prefix. Update the version in the Claude manifest, the root marketplace and the `swift-security-expert` entry together.

## Before merging

Run these checks from the repository root.

```sh
claude plugin validate --strict .
claude plugin validate --strict --profile directory ./plugin
npx skills add . --list
```

In a clean project, install from the PR branch with `npx skills add https://github.com/ivan-magda/swift-security-skill/tree/<branch>` and try each skill by name. For upgrades, keep a second project on the prior version. After merging, run `npx skills update -p --source ivan-magda/swift-security-skill` there and check the paths and commit in `skills-lock.json`.

Keep the 14 reference files under the skill. Use placeholders in documentation, preserve the contrast between correct and incorrect examples and check the scenarios in `tests/`. Never use a real signing identity or personal keychain in a documentation test.

Run `claude plugin marketplace update swift-security-skill` and `claude plugin update swift-security-expert@swift-security-skill` on a previous install after merge. Confirm the new version and exactly one skill with `claude plugin details swift-security-expert@swift-security-skill`.

## Publishing

Before future merges, check the tracked branch and Auto-publish setting. Once listed, a passing update on the tracked branch can go live before you tag a GitHub release.

Validate the PR branch in Claude Directory with plugin path `plugin`. After merge, compare the reviewed tree with `main` and inspect any differences. Validate `main` again and confirm the portal shows its current SHA. Increment the plugin version for each release and keep its marketplace entry in sync. Check existing tags and GitHub Releases before tagging. Publish a GitHub Release from the verified tag with upgrade notes. Submit the first version for review as a separate step. Track the security scan and policy decision in Versions.
