//go:build windows

package main

// main's shutdownSignals handles console events, including close and logoff.
// The transport and proxy file use the same pinned NTFS handles as hbx login.
const daemonPrivateHint = "Use a private NTFS upstream file with an owner-only DACL. Ctrl-C or Ctrl-Break stops the daemon."
