# isaac-vault

A broker that lets Isaac agents use logins without the model ever seeing a
secret. Agents request named actions (`login{site}`, `checkout{site,max}`);
a human approves each one with a passkey; the broker runs the action itself.
1Password stays the vault.

Status: under construction. Behaviour is specified in `features/`.

This repository is public on purpose: the design must hold up when an
attacker has read all of it. No secrets, tokens, hostnames, ports, or
machine paths belong here.
