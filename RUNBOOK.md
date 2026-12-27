# Portable operational runbook

Keep one private state directory per deployment, not one per chat or role. Never share its contents. Do not bypass a paused queue by changing state directory, model, release or account.

## 1. Verify the executable

Install Claude Code only from the official vendor. Choose an absolute **native executable** path, not a script, alias or symbolic link. Verify the official installation and pin the executable with SHA-256 before first use; if it changes, stop and deliberately re-verify and approve the replacement. The bridge verifies the pin at admission and before model invocation. Do not copy credentials or inspect auth token files.

PowerShell example (Windows; use a private directory under your own profile):

~~~powershell
$repo = (Get-Location).Path
$bridge = Join-Path $repo 'bridge.mjs'
$state = Join-Path $HOME 'codex-on-claude-state'
$exe = Read-Host 'Absolute path of the official native Claude executable'
Get-AuthenticodeSignature -LiteralPath $exe | Select-Object Status,@{n='Signer';e={$_.SignerCertificate.Subject}}
# Continue only if the signature and trusted Anthropic signer are valid.
$pin = (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash
# Store the trusted pin securely and compare against it on subsequent runs.
$a = (& $exe auth status --json | ConvertFrom-Json)
[pscustomobject]@{loggedIn=$a.loggedIn;authMethod=$a.authMethod;apiProvider=$a.apiProvider}
~~~

Expected auth is loggedIn true, authMethod claude.ai and apiProvider firstParty. Do not print the full JSON or any login token. That check confirms sign-in, not quota; account-enabled extra usage may still be charged.

macOS/Linux users: obtain the native absolute executable path from the verified official installation (resolve symlinks to the actual native file), compute a trusted pin with sha256sum or shasum -a 256, use the equivalent local shell paths and secure OS permissions. Platform behavior, launch restrictions and process-tree recovery should be validated on your installation.

## 2. Initialize local state

In a trusted private location, create the state directory, inputs, jobs, slots and sessions subdirectories. Copy config.example.json to state/config.json. Restrict state and copied inputs to the local owner/approved administrators. Do not commit this state or point at a shared workspace. Do not migrate incompatible older state.

~~~powershell
if(Test-Path -LiteralPath $state){throw 'Existing state: inspect health; do not overwrite'}
New-Item -ItemType Directory -Path $state | Out-Null
foreach($name in @('inputs','jobs','slots','sessions')){
  New-Item -ItemType Directory -Path (Join-Path $state $name) | Out-Null
}
Copy-Item -LiteralPath (Join-Path $repo 'config.example.json') -Destination (Join-Path $state 'config.json')
node $bridge health $state
~~~

An existing state can be reused after verification; never recreate it to avoid prior records or rate limits. The sample configuration sets three workers and allows officially documented exact Opus 5.6, Sonnet 5.6 and Haiku 5.5 IDs. Provider account availability is separate. Updating the allowlist requires independent official model-ID confirmation; exact ID metadata is checked on completion.

## 3. Preview and submit

Create one request UUIDv4 for each logical task. Retain it from admission through completion. Select model/mode and explicit effort only if requested. For new Opus high/xhigh/max reviews the omitted timeout is 300s; otherwise 120s. Explicit timeout takes precedence within 1s–300s. Sonnet/Haiku or other ordinary aliases remain supported, but do not substitute an alias for a requested exact version.

Use explicit selected sanitized text/diff files under inputs. Preview performs local validation only and returns selected names, text byte counts and payload fingerprint; no raw source or provider request. If the user has not approved the transfer, scopeApproved must be false. Do not upgrade it to true or use --approve-live merely because preview is valid.

~~~powershell
$id = [guid]::NewGuid().ToString()
$request = Join-Path $state "inputs/request-$id.json"
$task = @{
  requestId=$id
  project='synthetic-demo'
  mode='review'
  model='claude-opus-5-6'
  task='Review an invented toy comparison for an off-by-one bug.'
  files=@()
  scopeApproved=$false
}
$task | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $request -Encoding utf8
node $bridge preview $state $request
~~~

After the user actually approves the exact material and Anthropic as recipient, save scopeApproved true for that request. The illustrative task does not constitute approval. Then:

~~~powershell
node $bridge submit $state $request $exe $pin --approve-live
~~~

Use the job UUID returned by submit to monitor and collect. For parallel work, record the requested role → job UUID in your coordinator. Generic roles are review and implementation-plan; choose model/effort independently per task. Accepted means durable request receipt, not successful provider call. Waiting, reserved, auth check, provider-launching, process-started and terminal progress are distinct. The child process starting does not prove provider acceptance. Only a verified completed provider receipt proves a completed response.

~~~powershell
node $bridge status $state '<returned-job-uuid>'
node $bridge result $state '<returned-job-uuid>'
node $bridge cancel $state '<returned-job-uuid>'
~~~

Use the actual returned UUID, not the placeholder. If response is lost, inspect status/health and resubmit identical approved request with the same UUID if appropriate. Do not invent another UUID to retry uncertain charged work. Read results only on complete; do not expose unverified answers or misleading status. The CLI result can contain bounded provider-reported usage fields, not verified billing/credits.

### Model and cost selection

Default Opus review high effort; implementation-plan medium and other model review medium. Explicit supported effort overrides default; unsupported effort fails. Exact provider model IDs must be allowlisted and uniquely identified in returned usage. Do not silently switch models. Subscription sign-in does not guarantee included usage or disable already-enabled extra credits. Fable can require usage credits, so each approved Fable task must contain creditModelApproved:true only after separate informed owner approval of the cost possibility. No account change or credit purchase is performed by setting this field. No Fast or paid probe.

### Follow-up

Create a new request UUID and separate approved input filename. Keep same project/model/mode/policy/executable and add resume with the last completed owned bridge job UUID. Omit effort to inherit prior resolved effort or explicitly choose another supported effort with the new approved task. Only selected approved context may be sent; prior provider conversation is resumed. A verified never-provider-started failure may release the exact previous claim so a newly approved follow-up can use the last completed session. A charged/unknown/cancelled job cannot be replayed by creating a duplicate UUID. Never resume foreign histories.

## 4. Rate limits and administrator recovery

Read-only health shows paused state, worker/queue/lock/slot information and held/stalled receipts. A structured rate-limit or credit-limit failure pauses dispatch and preserves waiting tasks. Already-running requests may finish; cancellation of never-provider-started tasks frees queue capacity without launching new workers.

Only after explicitly confirming the owner has available usage again, resume previously approved queued tasks:

~~~text
node bridge.mjs resume-queue <state-dir> --confirm-cleared
~~~

A local persistence error is not a provider error: the slot remains held, and a safely validated redacted result might be recoverable without another model call. Confirm all recorded worker/provider processes have stopped. A PID can be reused, so do not assume ownership; uncertain/wrong/alive records are not proof of death. Use only the exact known job or lock.

~~~text
node bridge.mjs recover-result <state-dir> <job-uuid> --confirm-stopped
node bridge.mjs abandon <state-dir> <job-uuid> --confirm-stopped-and-abandon
node bridge.mjs resolve-lock <state-dir> <admission|dispatch|slots|commit:job-uuid> --confirm-owner-stopped
node bridge.mjs quarantine-incomplete <state-dir> <job-uuid> --confirm-never-dispatched
node bridge.mjs reconcile-preprovider <state-dir> <job-uuid> --confirm-never-provider-started
~~~

These commands all require explicit administrator confirmation, exact identity and supported proof. A previously validated result receipt binds job/session/model/policy/request fingerprint and cannot be exposed if cancelled, invalid or uncertain. Quarantine preserves the incomplete UUID tombstone; reconcile-preprovider acts only with absence of execution evidence. Orphan/unknown slots, corrupt receipts or reused/live PIDs may require manual investigation. Do not delete locks or slots blindly or auto-replay paid requests. Never use an older release or new account to evade a pause.

## 5. Distribution and updates

Run node --test bridge.test.mjs and node preflight.mjs offline. Verify all intended source files, hashes and Git diff. Review code and preserve private state before updating. No automatic installation, repository write, hardware operation, API wake, deployment or direct Dot connection is included.