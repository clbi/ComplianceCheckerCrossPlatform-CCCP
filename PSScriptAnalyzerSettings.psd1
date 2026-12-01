@{
    Severity     = @('Error', 'Warning')
    ExcludeRules = @(
        'PSAvoidUsingWriteHost',          # the CLI and console reporter write to the host on purpose
        'PSUseShouldProcessForStateChangingFunctions',
        'PSUseSingularNouns',
        'PSReviewUnusedParameter'         # test types and script checks share a fixed (Provider, Context, Check) signature
    )
}
