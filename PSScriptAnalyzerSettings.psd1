@{
    Severity     = @('Error', 'Warning')
    ExcludeRules = @(
        'PSAvoidUsingWriteHost',          # the CLI and console reporter write to the host on purpose
        'PSUseShouldProcessForStateChangingFunctions',
        'PSUseSingularNouns'
    )
}
