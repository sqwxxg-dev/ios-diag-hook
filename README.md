# ios-diag-hook

Diagnostic dylib for an iOS app that dies right after launch with an uncaught
exception, on a device with no jailbreak and no TrollStore.

It is a plain dylib injected into a re-signed `.ipa`, so the install path is
ordinary sideloading (Sideloadly, iLoader, AltStore). No substrate, no
`/var/jb`, no private frameworks.

## What it records

* a timeline from the moment dyld loads it: pid, bundle, OS, device, `HOME`;
* heartbeat lines at 0.5 / 1 / 2 / 3 / 4 / 6 / 9 s, so the log shows how long
  the process actually survived;
* application lifecycle events (`didFinishLaunching`, `didBecomeActive`,
  `window didBecomeVisible`, ...), which locate the crash between "early init"
  and "a timer or network callback";
* the entitlements the running process really has — `aps-environment`,
  `applesignin`, `application-identifier`, `get-task-allow`. A free Apple ID
  provision cannot carry the first two, and that difference is the usual cause
  of a runtime abort in an app resigned by Sideloadly;
* on an uncaught `NSException`: name, reason, `userInfo`, the managed call
  stack, and a native backtrace;
* on `std::terminate` and on `SIGABRT` / `SIGSEGV` / `SIGBUS` / `SIGILL` /
  `SIGFPE`: the signal and a native backtrace.

The report is written to `<app container>/Documents/diag.log`, mirrored to
stderr (visible in `idevicesyslog`), and — for the exception path — rendered on
screen for 30 seconds so a screenshot is enough.

## Build

CI builds `libDiag.dylib` for arm64 and attaches it to the rolling `build`
release:

```
gh release download build -p libDiag.dylib
```

## Use

```sh
python tools/inject_ipa.py --ipa app.ipa --dylib libDiag.dylib -o app-diag.ipa --force
```

Install the result with the usual sideloading tool, launch the app, then take
the log:

* screenshot of the on-screen report, or
* `Documents/diag.log` from the app container (Files app, if the app shares
  documents), or
* `idevicesyslog` output filtered by the bundle id.

## Reading the result

| symptom | meaning |
| --- | --- |
| no log file at all | dylib never loaded — the injector or the signature is wrong, not the app |
| log ends at `main queue reached` | crash during early view/engine setup |
| log ends after `alive t=2.0s` | asynchronous failure — timer, network answer, or a background task |
| `aps-environment: <missing>` | the provision strips push; apps that require it abort at runtime |
| `SIGABRT` right after an `UNCAUGHT` line | the app throws its own exception; the reason line names it |
