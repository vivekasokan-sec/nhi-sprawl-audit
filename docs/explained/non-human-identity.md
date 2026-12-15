# What is a non-human identity?

## Beginner explanation

A non-human identity is an account a program uses, not a person. Examples are a service account that a backup job uses, an AWS access key that a build server uses, and an Entra app registration that a script uses. People call these NHIs.

They are easy to forget. The person who created the account leaves. The job is turned off. The password still works.

## A simple example

In the sample files, `svc-stale` is a service account. Its name starts with `svc-`, so this tool treats it as in scope. `viveka.admin` in the lab is a person account with no service principal name, so the lab export excludes it even though the account is in Domain Admins.

## Why it matters

The Midnight Blizzard write-up describes a legacy test account and a legacy test application. Those are non-human identities that were still allowed to do a lot. Reviewing them from an export is the job this tool does. It is not a scan of a live tenant.
