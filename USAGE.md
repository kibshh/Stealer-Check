# How to use the console

A short path through the dashboard, from first launch to a routine. Install steps are in the [README](README.md).

## First session (about 30–60 minutes)

1. **Settings → Your email addresses.** Add every address you use for accounts, including old ones. Add a Have I Been Pwned API key only if you have a subscription; without one the free provider is used.
2. **Overview → Run all quick checks.** This runs the breach lookup and the browser and computer checks together. The full antivirus scan and the root audit are not included because they are slow or ask for your system password.
3. **This computer first.** Read its findings before anything else. Anything marked *critical* (malware, a program reading browser files, an infostealer-log hit) means this computer may be infected:
   - Do **not** change passwords on it. Use another device you trust, such as your phone.
   - Run the **full antivirus scan** and the **root audit** (Linux) from the same page.
   - Follow **Playbook → 2 · Is this computer clean?**
4. **Overview → Do these first.** Work through the list from the top. Each finding opens with concrete steps.
5. **Browsers & sessions.** Delete passwords and cards saved in the browser after they are in your password manager, remove extensions you don't need, and log out everywhere on sites where a stolen session would hurt.

## Moving your accounts

Open **Accounts tracker**. It fills itself from breaches, saved browser passwords and detected sessions; add any missing account by hand.

Go through it in the order shown at the top of the page (email first, then your phone platform account and your password manager, then social, banking, everything else). For each account, on a trusted device:

1. Generate a new password in your password manager and set it on the site.
2. Log out all other sessions.
3. Turn on 2FA (an authenticator app or passkey beats SMS).
4. Tick the boxes in the tracker. They save automatically.

Use **Hide** for accounts that aren't yours or that you don't care about, so the list stays useful.

## If something is already wrong

If an account was taken over, go straight to **Playbook → 1 · If an account was taken over** and do it from a trusted device, before anything else in the console.

## Keeping it up

| How often | What |
|---|---|
| Monthly | Run all quick checks; recheck sessions and extensions |
| Every few months | Full antivirus scan, root audit (Linux) |
| After installing unfamiliar software, or anything suspicious | This computer checks immediately |
| When you create a new account | Add it to the tracker with a generated password |

For ongoing breach alerts without a subscription, register your addresses at https://haveibeenpwned.com/NotifyMe.

## Good to know

- The console only gives advice. It never changes anything on your system or accounts, and it never asks for a password.
- "Nothing found" is reassuring, not proof: malware already running can hide from checks run on the same computer.
- On Windows, close Chrome and Edge before the browser checks, and run the console as administrator for the full results.
- Stop the console with **Ctrl+C** when you're done. The login link stops working.
