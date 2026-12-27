# GitHub Actions

The active CI workflow tests the source and portable launcher on a Python 3.11–3.14 matrix. Both .example files here are inactive templates for a target repository you maintain.

## Read-only review

1. Add a reviewed copy of the portable launcher to tools/depdoctor.pyz in the target project's default branch. If ignored, explicitly include the reviewed file when staging the change.
2. Copy [review-pr.yml.example](review-pr.yml.example) to .github/workflows/review-pr.yml in the target project.
3. Test with a pull request changing a dependency. The job reads the two checkouts separately, runs the trusted base launcher and writes a job summary.
4. Adjust the threshold for your team. Supported manifests are needed in both snapshots. Add --osv only if both inventories may be shared with OSV.

The template is offline and requests read permission only. Avoid adding secrets to untrusted PR workflows. Pin external actions to reviewed commit SHAs according to your project's policies.

## Optional Python update draft

[patch-pr.yml.example](patch-pr.yml.example) is a separate, manually dispatched workflow. Review it before enabling. It requests write permissions for contents and pull requests, sends exact package coordinates to OSV and can push a new branch and open a draft PR. It does not merge.

Use the reviewed launcher on the default branch as above. Install under .github/workflows/patch-pr.yml only if the owner permits this automation and GitHub Actions can create pull requests. Dispatch from the trusted default branch. Inspect the diff, regenerate related locks and run application tests before merging. If a branch is created but PR creation fails, inspect the branch and job log before retrying.

Neither template runs in the demo. Verify the templates in your GitHub environment where permissions and branch rules may vary.

See [GitHub token permissions](https://docs.github.com/en/actions/how-tos/write-workflows/choose-what-workflows-do/controlling-permissions-for-github_token) and [gh pr create](https://cli.github.com/manual/gh_pr_create).
