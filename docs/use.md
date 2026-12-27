# Use SAM

Everything you need to run your AppImages in a sandbox: getting SAM onto your
computer, your first sandbox, and what each setting does. SAM works on the
command line at the moment; a new window is being built.

- **[Install SAM](install.md):** what your computer needs, installing the
  AppImage, and your first sandbox.
- **[User guide](guide.md):** the commands, every setting group by group, and
  what to do when an app does not work.
- **[Permissions reference](permissions.md):** every
  permission key, preset files, and changing several apps at once.
- **[What's new](../CHANGELOG.md):** what changed in each version of SAM,
  newest first.

## The short version

1. **Install SAM.** `sam-jail discover` lists the AppImages in your usual
   folders.
2. **Create the sandbox** with `sam-jail add App.AppImage`.
3. **Look over the access** with `sam-jail info app`, and confirm it with
   `sam-jail review app`.
4. **Start the app** with `sam-jail run app` or from your application menu.

Not sure an app gets what it needs? `sam-jail verify app` checks from
inside the sandbox that it shows your home and folders as SAM decided and
that the other settings it checks apply.
