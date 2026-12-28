# Use DSF in a new project

Follow the steps in order. At the end you will trigger a fake attack and see it
in the dashboard. The example project is **Laravel**; for Node.js or Python see
[the end](#nodejs-or-python).

## The idea

You do **not** copy DSF into your project. Three things run side by side:

```
your app  ──▶  agent  ──▶  server + dashboard
 (SDK)         (same machine)    (shows incidents, sends alerts)
```

| Part | What you do with it |
|---|---|
| **SDK** | a small library you add to your project |
| **Agent** | a program that runs next to your app and keeps the fake files and fake keys |
| **Server** | a program with a web dashboard where you see what happened |

A **canary** is a fake key. It opens nothing, so anyone who uses it was snooping.

## Before you start

- This guide expects DSF in `~/Desktop/AI-bots-maze`. If yours is elsewhere,
  change that path in the commands.
- You need Linux, `make`, Go 1.26.12 or newer, Node.js 22, PHP 8.2 or newer,
  Composer and PostgreSQL 16.
- You will use **three terminals**: one for the server, one for the agent, one
  for your project.

## Step 1: Build DSF (once)

```bash
export PATH="$HOME/.local/go-1.27.5/bin:$PATH"
make -C ~/Desktop/AI-bots-maze agent server dashboard
mkdir -p ~/.local/bin
cp ~/Desktop/AI-bots-maze/bin/dsf-agent ~/Desktop/AI-bots-maze/bin/dsf-server ~/.local/bin/
```

Check: `dsf-agent version` prints a version number. If it says "command not
found", open a new terminal.

## Step 2: Start the server (terminal 1)

This is a setup for trying DSF on your own computer. For a real server use the
[server guide](SERVER.md).

**2a. Create a database (once).** The first two lines say where PostgreSQL is.
The paths below are for a copy unpacked in `~/.local/pgsql-16`; for an installed
PostgreSQL use `PG=/usr/lib/postgresql/16/bin` and skip the first line.

```bash
export LD_LIBRARY_PATH="$HOME/.local/pgsql-16/root/usr/lib/x86_64-linux-gnu"
PG="$HOME/.local/pgsql-16/root/usr/lib/postgresql/16/bin"
mkdir -p ~/.local/share/dsf && chmod 700 ~/.local/share/dsf
$PG/initdb -D ~/.local/share/dsf/pg -U dsf --auth=trust
```

**2b. Start the database.** Run this again after a reboot, with the first two
lines of 2a.

```bash
$PG/pg_ctl -D ~/.local/share/dsf/pg -o "-k $HOME/.local/share/dsf -c listen_addresses='' -c jit=off" -l ~/.local/share/dsf/pg.log -w start
```

**2c. Write the server's settings (once).**

```bash
(umask 077; echo "postgres://dsf@/postgres?host=$HOME/.local/share/dsf" > ~/.local/share/dsf/database_url)
dsf-server keygen -out ~/.local/share/dsf/secret_key
cat > ~/.local/share/dsf/server.json <<EOF
{
  "listen": "127.0.0.1:8443",
  "database_url_file": "$HOME/.local/share/dsf/database_url",
  "secret_key_file": "$HOME/.local/share/dsf/secret_key",
  "dashboard_dir": "$HOME/Desktop/AI-bots-maze/dashboard/dist"
}
EOF
```

**2d. Create your login (once).** Use your own email. After pressing Enter, type
a password of at least 12 characters and press Enter again. The password is
visible while you type.

```bash
dsf-server -config ~/.local/share/dsf/server.json create-owner -org "Me" -email you@example.com
```

**2e. Start the server** and leave this terminal open.

```bash
dsf-server -config ~/.local/share/dsf/server.json run
```

Check: <http://127.0.0.1:8443> shows a sign-in page.

## Step 3: Connect the agent (terminal 2)

**3a. Get a token from the dashboard (once).**

1. Sign in at <http://127.0.0.1:8443>.
2. Open **Projects**, type your project's name and press **Create project**.
3. Open **Agents** and press **Create enrolment token**.
4. In the command shown, copy only the token: the text between the quotes,
   starting with `dsfe_`. It works once, for one hour.

**3b. Enrol (once).** Run this, then paste the token and press Enter. It writes
the agent's settings file for you.

```bash
dsf-agent enroll -server http://127.0.0.1:8443 -name dev-1 -token-file ~/.local/share/dsf/agent.token \
  | python3 -c 'import json,os,sys; t=sys.stdin.read(); c=json.loads(t[t.index("{"):]); c["decoys"]={"data_dir":os.path.expanduser("~/.local/share/dsf/agent")}; print(json.dumps(c,indent=2))' \
  > ~/.local/share/dsf/dsf.json
```

**3c. Start the agent** and leave this terminal open.

```bash
dsf-agent run -config ~/.local/share/dsf/dsf.json
```

Check: within a minute the dashboard's **Agents** page shows `dev-1` as online.

## Step 4: Create the traps (terminal 3)

```bash
dsf-agent decoys create -config ~/.local/share/dsf/dsf.json
dsf-agent canary issue -config ~/.local/share/dsf/dsf.json api_token
```

The first command creates fake files. The second prints a fake key: **copy the
`value` now**, it is shown only once. You will use it in step 7.

Later, put a fake key where a snooper would look, for example an old-looking
note or settings file. Never put it where your app really uses it.

## Step 5: Add the SDK to your project (terminal 3)

Run these **inside your project's folder**.

**5a. Install it.**

```bash
composer config repositories.dsf path ~/Desktop/AI-bots-maze/sdk/php
composer require dsf/sdk:@dev
```

**5b. Tell your app where the agent is.**

```bash
cat >> .env <<EOF

DSF_AGENT_SOCKET=$HOME/.local/share/dsf/agent/run/agent.sock
DSF_ACTOR_KEY=$(openssl rand -hex 32)
EOF
```

**5c. Create `config/dsf.php`:**

```php
<?php

return [
    'socket' => env('DSF_AGENT_SOCKET'),
    'actor_key' => env('DSF_ACTOR_KEY'),
];
```

**5d. In `app/Providers/AppServiceProvider.php`**, put this inside the
`register()` method. Change `my-project` to your project's name, using only
small letters, numbers and hyphens.

```php
$this->app->singleton(\Dsf\Client::class, fn () => new \Dsf\Client(
    (string) config('dsf.socket'),
    integration: 'my-project',
    logger: fn (string $message) => logger()->warning($message),
));
```

## Step 6: Add two traps to your code

**6a. Create `app/Http/Controllers/TrapController.php`:**

```php
<?php

namespace App\Http\Controllers;

use Dsf\Action;
use Dsf\Client;
use Dsf\Kind;
use Illuminate\Http\Request;

class TrapController
{
    public function __construct(private readonly Client $dsf) {}

    /** A page nothing links to: whoever opens it is looking around. */
    public function adminBackup(Request $request)
    {
        $id = $this->dsf->registerResource(Kind::Configuration, 'routes/admin/backup');

        if ($id !== null) {
            $this->dsf->interaction($id, Action::Accessed, $this->actor($request));
        }

        abort(404);
    }

    /** Checks whether a key somebody sends is one of the fakes. */
    public function status(Request $request)
    {
        $this->dsf->checkCanary((string) $request->bearerToken(), used: true, actorRef: $this->actor($request));

        abort(401);
    }

    /** A stable, anonymous name for one visitor. */
    private function actor(Request $request): string
    {
        return Client::actorRef($request->ip().'|'.$request->userAgent(), (string) config('dsf.actor_key'));
    }
}
```

**6b. Add to `routes/web.php`:**

```php
Route::get('admin/backup', [\App\Http\Controllers\TrapController::class, 'adminBackup']);
Route::get('internal/status', [\App\Http\Controllers\TrapController::class, 'status']);
```

## Step 7: Test it

Start your app:

```bash
php artisan serve
```

In another terminal, pretend to be an intruder. Replace `PASTE_FAKE_KEY` with
the value from step 4.

```bash
curl -s -o /dev/null -w "%{http_code}\n" http://127.0.0.1:8000/admin/backup
curl -s -o /dev/null -w "%{http_code}\n" -H "Authorization: Bearer PASTE_FAKE_KEY" http://127.0.0.1:8000/internal/status
```

You should see `404`, then `401`. The visitor learns nothing.

Now open the dashboard, select your project and open **Incidents**. Within a few
seconds there is an incident with **high** priority, saying a canary credential
was used. Click it to see why.

To be told about incidents, add a rule under **Alert Rules** (email, Slack,
Discord or webhook).

## Use it in your real code

Wherever your app checks a password, API key or token, add one line:

```php
$dsf->checkCanary($value, used: true, actorRef: $actor);
```

- Get `$dsf` by adding `\Dsf\Client $dsf` to the method's parameters.
- Make `$actor` the same way as the `actor()` method above.
- Real passwords never leave your app: only values that look like DSF fakes are
  sent.
- It only records. Your app decides as before whether to let someone in.
- If the agent is off, your app keeps working.

## If nothing shows up

| Check | How |
|---|---|
| The agent is running and connected | `dsf-agent status -config ~/.local/share/dsf/dsf.json` |
| Your app uses the right socket | the `DSF_AGENT_SOCKET` line in `.env`, then `php artisan config:clear` |
| The SDK could not reach the agent | warnings in `storage/logs/laravel.log` |
| Only one trap was triggered | one page visit alone is too little for an incident; see **Security Events** |
| The fake key is wrong | issue a new one (step 4) and copy the whole value |

## Stop and start again

Stop the server and agent with **Ctrl+C**. Stop the database with:

```bash
$PG/pg_ctl -D ~/.local/share/dsf/pg stop
```

To start again: **2b**, **2e**, then **3c**. Nothing else needs repeating.

## Before you put it online

- The Composer path in step 5a works only on your computer. Copy `sdk/php` into
  your project and point Composer at that copy.
- Run the server with HTTPS: see the [server guide](SERVER.md).
- If your web server runs as another user (such as `www-data`), give it
  [access to the agent](LOCAL_AGENT.md#let-an-application-connect).
- DSF is a release candidate (1.0.0-rc.1). It warns you; it does not block
  anyone. Do not make it your only protection.

## Node.js or Python

Steps 1 to 4 are the same. Then install the SDK in your project:

```bash
npm install ~/Desktop/AI-bots-maze/sdk/nodejs
```

```bash
pip install ~/Desktop/AI-bots-maze/sdk/python
```

Copy the traps from the [Express example](../../examples/express/server.js) or
the [FastAPI example](../../examples/fastapi/main.py). The
[SDK guide](../integrations/SDKS.md) lists every call.
