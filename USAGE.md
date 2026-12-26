# How to use the console

A short path through the dashboard, from first launch to a routine. Install steps are in the [README](README.md).

## First session (about 30–60 minutes)

1. **Settings → Your email addresses.** Add every address you use for accounts, including old ones. Add a Have I Been Pwned API key only if you have a subscription; without one the free provider is used.
2. **Overview → Run all quick checks.** This runs the breach lookup and the browser and computer checks together. The full antivirus scan and the root audit are not included because they are slow or ask for your system password.
3. **This computer first.** Read its findings before anything else. Anything marked *critical* (malware, a program reading browser files, an infostealer-log hit) means this computer may be infected:
   - Do **not** change passwords on it. Use another device you trust, such as your phone.
   - Run the **full antivirus scan** and the **root audit** (Linux) from the same page.
   - Follow **Playbook → 2 · Is this computer clean?**
4. **Set up your password manager before changing any password.** Many findings tell you to move a password into it or replace a password with a generated one, so it has to be ready first. Follow **Playbook → 3 · Use a password manager**:
   - Install it on your phone first. Add it on this computer only once this computer's scans are clean.
   - Choose a master password you don't use anywhere else (a passphrase of 5–6 random words), and keep a paper copy of it and of the recovery code at home.
   - Turn on 2FA for the password manager itself, with an authenticator app that isn't the password manager.
   - Turn off password saving in the browser, so new passwords go into the password manager.
   - Already have one? Check these settings anyway.
5. **Overview → Do these first.** Work through the list from the top; it's sorted with the most serious first. Each finding opens with concrete steps. See [What each severity means](#what-each-severity-means) for how urgent each one is.
6. **Browsers & sessions.** Delete passwords and cards saved in the browser after they are in your password manager, remove extensions you don't need, and log out everywhere on sites where a stolen session would hurt.

## What each severity means

Every finding has a label. It tells you how urgent the finding is; the finding itself tells you what to do.

| Label | What it means | What to do | When |
|---|---|---|---|
| **CRITICAL** | This computer or an account is probably compromised right now: malware found, a program reading browser passwords, your address in an infostealer log. | Stop using this computer for logins. Follow the **Playbook** from another device you trust, such as your phone: secure your email first, change passwords and log out all sessions. Then clean the computer. | Immediately, before anything else |
| **HIGH** | Not an attack yet, but an attacker would get a lot with little effort: passwords saved in the browser, missing security updates, an extension installed by someone else, a password in a recent breach. | Do the steps in the finding: move the passwords into your password manager and change them, install the updates, remove the extension. | Today, or within a few days |
| **MEDIUM** | A real weakness that makes an attack easier: logged in to important accounts whose sessions could be stolen, an older breach that included a password, disk not encrypted, automatic security updates off, old virus signatures, an extension with broad access. | Fix it when you can set aside some time. | Within a few weeks |
| **LOW** | Good habits, small risk: leaks without passwords, logins that last more than a year, no firewall while some service listens on the network. | Fix it when convenient, or leave it if you understand the risk. | Whenever you like |
| **INFO** | Context or "all good". Nothing is wrong. | Nothing; read it if you're curious. It doesn't lower your score. | — |

If you're short on time, clear every CRITICAL and HIGH first. The score on the Overview page goes up as you fix things, so it shows your progress.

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
