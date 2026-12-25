# SkyHire on Render (website + M-Pesa payments)

```
site/      the website (free static site on Render)
backend/   the M-Pesa server (a paid Render web service with a small disk)
render.yaml   tells Render how to create both
```

Why a paid instance for the backend: it keeps payment records in a file. Free Render services go to sleep after 15 minutes without visitors and lose their files on every restart, so payments and unlock records would disappear. A paid instance with a disk does neither. The website itself can stay on the free static plan. Check Render's pricing page for current prices.

## 1. Put the project on GitHub
Create an empty repository on GitHub, then in this folder:
```
git init
git add .
git commit -m "SkyHire"
git branch -M main
git remote add origin https://github.com/YOUR-NAME/YOUR-REPO.git
git push -u origin main
```
`.gitignore` already keeps secrets and `node_modules` out.

## 2. Get Safaricom sandbox keys
At https://developer.safaricom.co.ke create an app with Lipa Na M-Pesa Sandbox. Copy the Consumer Key and Consumer Secret. The sandbox shortcode is 174379, and its passkey is shown on the Daraja "Lipa Na M-Pesa Online" simulate page.

## 3. Create both services on Render
1. In Render choose **New > Blueprint** and connect your GitHub repository.
2. Render reads `render.yaml` and lists two services: `skyhire-mpesa` and `skyhire-site`.
3. `skyhire-mpesa` uses the smallest paid plan (`starter`, because a disk needs a paid instance) in Frankfurt. Fill in `CONSUMER_KEY`, `CONSUMER_SECRET` and `PASSKEY`. For `ALLOWED_ORIGIN` type the website address you expect, for example `https://skyhire-site.onrender.com`. If Render gives the services different addresses, fix this value afterwards in the service's Environment tab.
4. Click **Apply** and wait for both to go live.

The callback address Safaricom calls is filled in automatically from the backend's own address.

## 4. Connect the website to the backend
1. Open the `skyhire-mpesa` service in Render and copy its address, such as `https://skyhire-mpesa.onrender.com`.
2. Put it in `site/config.js`:
   ```
   window.SKYHIRE_API = "https://skyhire-mpesa.onrender.com";
   ```
3. Commit and push. Render redeploys the site on its own.
4. Check that `https://YOUR-BACKEND/health` shows `{"ok":true}`.

## 5. Test in the sandbox
Open the website, open a Premium job and press **Pay to unlock**. In the sandbox, Safaricom sends the prompt to the test phone number from the Daraja simulator. Use the Render **Logs** tab on the backend if anything fails.

## 6. Add or change premium jobs
Edit `backend/jobs.json` (job id, fee, apply email), commit and push. The website decides which jobs show as Premium. The server decides the real fee and holds the apply email, so keep them in step.

## 7. Go live
1. In the Daraja portal use **Go Live** with your Paybill or Till number. Safaricom issues production keys and a production passkey.
2. In Render > `skyhire-mpesa` > Environment set `MPESA_ENV=production`, the new `CONSUMER_KEY`, `CONSUMER_SECRET`, `PASSKEY`, and your real `SHORTCODE`.
3. For a Till set `TRANSACTION_TYPE=CustomerBuyGoodsOnline` and add `PARTY_B` with the Till number.
4. Make one real payment of a small amount before announcing.
5. Optional: add your own domain to the site under its Settings tab, then update `ALLOWED_ORIGIN` to match.

## Good to know
- A service with a disk restarts for a few seconds on each deploy. A visitor paying at that exact moment may need to try again.
- Payments are in `/var/data/payments.json` on the disk. Render can snapshot the disk, and you can move to a database later.
- If Safaricom ever asks for a fixed server address to allowlist, tell me. Render's outbound addresses are not fixed by default and the options differ by plan.
- Posted jobs from visitors are saved only in their own browser until a database is added.
- Charging job seekers can be regulated where you operate. Only charge for real services.

## Run the checks on your computer
```
cd backend
npm install
npm test
```

## Accounts

Anyone can browse and search. Applying for a job, paying to unlock a premium job and posting a job all need a free account.

- Without the backend, accounts are kept in the visitor's own browser (demo mode) and the apply emails are in the page.
- With the backend connected (`SKYHIRE_API` set in `site/config.js`), accounts are real: passwords are hashed with scrypt, sessions are signed, and the server only gives out apply emails and M-Pesa prompts to logged-in visitors. Users are saved in `/var/data/users.json` on the disk, so back it up.
- `AUTH_SECRET` is optional. If you leave it out, `UNLOCK_SECRET` signs the sessions. Changing either logs everyone out.
