# What is a SARIF file?

## Beginner explanation

SARIF is a JSON format for tool findings. The name is Static Analysis Results Interchange Format. Version 2.1.0 is the one GitHub and many CI systems accept. This tool writes `report.sarif` so a pipeline can show the same findings it shows for a code scanner.

The file is a report. It is not a request to change your directory.

## A simple example

On the sample set the tool writes `report.sarif` next to `report.md`. The JSON has `"version": "2.1.0"` and a schema URL of `https://json.schemastore.org/sarif-2.1.0.json`. Each result has a `ruleId` such as `NHI-STALE-UNUSED`, a `level`, and a message. Critical and high are `error`, medium is `warning`, and low is `note`. The driver sets `precision` to `medium`.

## Why it matters

A Markdown report is for a person. A SARIF file is for the system that already collects scanner output. You can read either. CI in this repository does not validate the file against the full OASIS schema. It checks the fields this tool promises to write.
