# Check Point Welfare

A web app for the Check Point welfare group. Members log in with their phone number and PIN and see only their own record. The treasurer, secretary and admins record M-Pesa payments, start contributions, send PINs over WhatsApp and read the audit log. The super admin can make anyone an admin.

Running cost: KES 0 (Supabase free plan + GitHub Pages).

## What is where

| Path | What it is |
| --- | --- |
| `web/` | The app members open: `index.html`, `config.js` (project URL and public key), `supabase.js` (library) |
| `supabase/schema.sql` | Tables, privacy rules, PIN logins, roles and audit log. Run once in Supabase |
| `private/seed_members.sql` | The 206 members and their payments from the paper register. **Never put this in a public place** |
| `.github/workflows/keepalive.yml` | Calls the database once a day so the free project does not pause |

## Setting it up (about 20 minutes)

### 1. Create the Supabase project (John)
1. Go to https://supabase.com and sign up (free). "Continue with GitHub" is quickest.
2. Click **New project**. Name: `checkpoint-welfare`. Set a strong database password and keep it safe. Region: the one nearest Kenya on the list. Plan: Free.
3. Wait about 2 minutes for it to start.

### 2. Load the database
In the project, open **SQL Editor** > **New query**, then:
1. Paste all of `supabase/schema.sql` and press **Run**. It should finish with "Success".
2. New query: paste all of `private/seed_members.sql` and press **Run**. This loads the 206 members.
3. Check: run `select count(*), sum(paid) from member_balances;`. You should see `206` and `1294900`.
4. Make yourself super admin. New query, type your own PIN where shown, and run:
   ```sql
   select bootstrap_superadmin(
     (select id from members where full_name = 'YOUR NAME AS IN THE REGISTER'),
     '0715165000',
     'YOUR PIN');
   ```
   If you are not in the register, add yourself first:
   `insert into members(full_name, reg_no) values ('YOUR FULL NAME', 207);`
   Then clear the query window, so the PIN does not stay on screen. The app asks you to choose a new PIN the first time you log in.

### 3. Lock down sign-ups
**Authentication** > **Sign In / Providers**: turn **off** "Allow new users to sign up". Logins are only created from inside the app.

### 4. Connect the app
**Project Settings** > **API**: copy the **Project URL** and the **anon public** key into `web/config.js`. The anon key is meant to be public. The database rules decide what each person can see.

### 5. Put the app online
The app is three static files in `web/`. GitHub Pages hosts them for free:
1. Push this folder, **without `private/`**, to a GitHub repository.
2. Repository **Settings** > **Pages**: Source "GitHub Actions" or "Deploy from a branch". With a branch, choose `main` and the `/web` folder, or move the files to the repository root.
3. The link looks like `https://<github-user>.github.io/checkpoint-welfare/`. Put it in `APP_LINK` in `web/config.js`. It is used in the WhatsApp messages.

GitHub Pages on a free account needs a public repository. That is safe because no member data is in the repository: it is all in Supabase, behind the login.

## Daily use

- **New member login:** Members > open the member > Edit details (add the phone) > Create login. Pick or type a starting PIN, then tap Save and send by WhatsApp. WhatsApp opens on your phone with the message ready. Tap Send.
- **Forgotten PIN:** the same button now says Reset PIN.
- **Officials:** the Officials tab. Admins name treasurers and secretaries. Only the super admin adds or removes admins.
- **Payments:** Record payment. Type the M-Pesa code. A code that was already used is refused. Mistakes are reversed with a reason, never deleted.

## Security notes

- PINs are stored only as bcrypt hashes. Nobody, including the super admin, can read a PIN.
- Every table has row-level security. Members can read only their own rows. Writes go only through checked functions, and each writes the audit log.
- Supabase limits repeated login attempts. A PIN of 4 to 6 digits is accepted. Officials should use 6 digits.
