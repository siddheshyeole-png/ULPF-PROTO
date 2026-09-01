$PSScriptRoot = Split-Path -Parent $MyInvocation.MyCommand.Definition
& python "$PSScriptRoot\package-offline.py" @args
