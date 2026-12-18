# Connect CodeGuardian to GitHub

Do this after `infra/deploy.sh` has printed the webhook URL. You need admin rights on the repository.

## 1. Create the GitHub App

1. Open GitHub, Settings, Developer settings, GitHub Apps, New GitHub App.
2. Homepage URL: the console URL. Webhook URL: the URL from the deploy script, ending in `/webhooks/github`.
3. Webhook secret: the value of `WEBHOOK_SECRET` in `infra/.secrets.env`.
4. Repository permissions: Checks, read and write. Pull requests, read and write. Contents, read-only.
5. Subscribe to events: Pull request.
6. Create the app. Note the App ID, then generate a private key. A `.pem` file downloads. Keep it outside the repository.
7. Choose Install App and select the repositories to protect.

## 2. Give the app to CodeGuardian

In `infra/deploy.env`:

```bash
GITHUB_APP_ID=123456
GITHUB_PRIVATE_KEY_FILE=/c/Users/you/keys/codeguardian.pem
```

Run `bash infra/deploy.sh` again. The key goes to Key Vault, and GitHub mode changes from simulator to live.

## 3. Make the check required

1. Open a pull request first, so that GitHub knows the check name.
2. In the repository, open Settings, Rules, Rulesets, and create a branch ruleset for the default branch.
3. Turn on "Require status checks to pass" and add **CodeGuardian AI**. Select the app as the expected source, so nothing else can report that check.
4. Turn on "Require a pull request before merging" and "Block force pushes".

Until step 3 is done, a blocked pull request shows a failing check but can still be merged.

## 4. Check it

Open a pull request that adds `cursor.execute(f"SELECT * FROM t WHERE id = {user_id}")`. Within a few minutes the check should fail, the line should carry an annotation, and the merge button should be disabled. If nothing happens, open the app's Advanced page, where GitHub lists each delivery and the answer it got.

## Testing from your own machine

GitHub cannot reach localhost. Use a tunnel such as `cloudflared tunnel --url http://localhost:8088` and put its address in the webhook URL. In `.env`, set `GITHUB_MODE=live`, the App ID, the private key on one line, and your own random `WEBHOOK_SECRET`. A tunnel makes the console public, so set `API_KEYS` too.

A personal access token in `GITHUB_TOKEN` also works for a quick test. GitHub then shows a commit status instead of a check run, without line annotations.
