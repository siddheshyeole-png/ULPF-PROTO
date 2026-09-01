$PSScriptRoot = Split-Path -Parent $MyInvocation.MyCommand.Definition
& python "$PSScriptRoot\offline-check.py" @args
