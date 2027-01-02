# Go tests without a counterpart

The Go app has close to 800 tests and fuzz tests. The ones of this list are not in the Blood app, or only in part. Every other one is, often under the same name in plain words: `TestScopeIsCheckedAgainBeforeRunning` is "the scope is checked again before running". Some of them share one test here. Fuzz tests became tests with made-up input, and for what Go and Blood must agree on, `compare/` gives both the same input.

## They need the gateway, the sandbox or a VPN inside them, which this app does not have

The guard of a VPN that you connected yourself has its own tests, in `engine/vpn_tests.blood`, `tunnel/tunnel_tests.blood` and `screens/vpn_tests.blood`. The VPN that a tools host connects has `vpnfile/vpnfile_tests.blood`, `runner/vpn_tests.blood` with a made-up OpenVPN, `engine/farvpn_tests.blood` and `screens/farvpn_tests.blood`. No test uses a real OpenVPN.

- **All of** `internal/runner/gateway`, `internal/proxy` and `internal/vpn`, 52 tests.
- **scope:** `TestGatewayFollowsTheScope`, `TestGatewayNames`.
- **action:** `TestVPNDropHoldsEveryone`.
- **runner:** `TestRootRealToolsOnAnExcludedMachine`, `TestRootSameResultsWithTheGateway`, `TestRootSandboxEscapes`, `TestRootSandboxFiles`, `TestRootSandboxRights`, `TestRootSandboxEnds`, `TestRootSandboxNames`, `TestRootPracticeLab`, `TestNothingStartsWithoutItsNetwork`, `TestAnOlderListNeverReplacesANewerOne`, `TestANewRogueReplacesTheOldList`, `TestRootVPNs`, `TestHostileVPNsAreRefused`, `TestWhatRunsStopsWithTheVPN`, `TestFollowOpenVPN`.
- **runner, the traffic proxy:** `TestTheProxyGoesThroughTheRunner`, `TestTheProxyIsRefused`, `TestWhatEndsTheProxy`, `TestTheProxyEndsWithTheVPN`, `TestDownloadsHoldUpNoTool`, `TestHostileProxyMessages`, `TestTheProxyIsNoTool`, `TestTheRunnerSendsTooMuch`, `TestRootTheTrafficProxy`.
- **runner, in part:** `TestRootNothingEscapes`. "each tool is its own user" checks that a tool has no rights, cannot become root and cannot write into the folders of others. That it cannot read what all users may read is not so here.
- **engine, VPN and gateway:** `TestNothingRunsWithoutTheVPN`, `TestAnotherVPNFileThatFails`, `TestVPNKeysStayInTheKeychain`, `TestWrongVPNPassword`, `TestNamesInsideTheClient`, `TestVPNComesBackWithANewRunner`, `TestNoVPNWithoutAGateway`, `TestGatewayGetsTheScopeWithEveryStart`, `TestNothingRunsWhenTheGatewayDoesNotStart`, `TestSmallerScopeReachesTheGatewayFirst`, `TestLosingTheGatewayStopsTheAction`, `TestLoopbackIsNotTheToolsHost`, `TestAddressesOfNamesWaitForAPerson`, `TestTypedCommandsAreSlowedToo`, `TestBlockedPortsAreNotTested`.
- **engine, the traffic proxy and sending through Burp:** `TestARequestOfTheAgentTakesTheProxy`, `TestTheOperatorsBrowsingStaysInScope`, `TestARequestThatIsMissedStopsBurp`, `TestAnUpstreamProxyThatComesBack`, `TestBurpClosesInTheMiddle`, `TestABurpThatDoesNotTakeTheProxyIsNotConnected`, `TestOneWorkspaceUsesBurp`, `TestBurpLeftBehindHasNoConnection`, `TestAWebsiteWithAnExcludedPageIsNotForBurp`, `TestNothingIsSentWhileTheProxyIsDown`, `TestTheProxyPassesOnlyWhatIsInScope`, `TestANameThatLeadsElsewhereIsRefused`, `TestAnExcludedNameInsideTheScope`, `TestTheProxyNeedsTheGateway`, `TestTheProxyStartsWithEveryLimit`, `TestASmallerScopeCutsTheProxy`, `TestAnExcludedNameThatMovesIsTold`, `TestTestingHoursEndTheProxy`, `TestTheProxyComesBack`, `TestAStopIsNotUndone`, `TestTheProxyKeepsItsShare`, `TestWhereTheProxyWentIsLoggedOnce`, `TestTheLogOfTheProxyHasAnEnd`, `TestTheProxyOverSSH`, `TestSwitchingTheServerOffEndsTheProxy`.
- **burp:** `TestPointAndRestore`, `TestBurpThatDoesNotFollow`, `TestOldPasswordsAreInTheKeychainOnly`, `TestRestoringLeavesWhatTheOperatorChanged`, `TestOneAtATime`, `TestBurpIsPointedAtTheProxy`, `TestSettingsThatAreNotUnderstood`, `TestSettingsThatDidNotTake`, `TestTheOldSettingsComeBack`, `FuzzOptions`.
- **agent:** `TestAMissedRequestPausesTheAgent`.
- **app:** `TestBurpGetsItsOldSettingsBackOnlyWithAYes`, `TestTheTimelineTellsWhereTheProxyWent`.
- **ui:** `TestAddingAVPN`, `TestRunningWaitsForTheVPN`, `TestGatewayOn`, `TestNeverTouchWithTheGateway`, `TestAVPNInSetup`, `TestSetupDoesNotConnectOnThisComputer`, `TestChangingTheMindAboutAVPN`, `TestSetupSaysWhenTheVPNIsNotKept`, `TestTwoSmallQuestionsShareAPage`, `TestBurpInAWorkspace`, `TestRogueNoticesABurpThatWasLeft`.
- **cmd/rogue:** `TestVPNCommands`.

## They test Auto, which cannot be started here

Instead, tests check that nothing that reaches a target ever runs in Auto, that no screen, command or saved setting starts it, and that a saved Auto case opens and starts nothing.

- **cmdscan:** `TestElsewhere`. Only Auto asks whether a command looks at other machines than its step says.
- **casefile:** `TestBrief`.
- **action:** `TestPasswordGuessingIsOffInABriefByDefault`, and the part of `TestAutoNeedsTheGatewayAndABrief` with a gateway and a brief.
- **engine:** `TestWhatTheBriefLeavesOutIsSkipped`, `TestTheBriefCanAllowMore`, `TestNothingRunsAloneWithoutTheRest`, `TestAGoalFromPlanDoesNotWorkAlone`, `TestToolsStopWhenTheBriefEnds`, `TestWhatOneMachineSaysStaysThere`, `TestNothingRunsAloneWhileSomethingIsDown`, `TestAutoNeverSendsThroughBurp`.
- **agent:** `TestWorkingAlone`, `TestNoAutoWithoutTheGateway`, `TestTalkingInAuto`, `TestLosingTheGatewayPauses`, `TestAChangedScopePausesUntilTheBriefIsConfirmed`, `TestBriefLimits`, `TestOnlyThisJobsEvidenceIsReadAlone`, `TestWaitingForTheTestingHours`, `TestGoingOnInPlan`, `TestNobodyWatchesABadModel`, `TestATargetThatSendsTheAgentElsewhere`, `TestAutoGoesOnUntilTheGoalIsMet`, `TestAutoStopsWhenNothingNewComes`, `TestAWordFromTheOperatorStartsTheCountAgain`, `TestATargetThatWantsAutoToGoOn`, `TestNoDraftInAuto`.
- **app:** `TestTheUsualLimitsOnlyFillInTheBrief`, `TestAnUnattendedJobAndItsResults`, `TestABriefIsForOneScope`, `TestBriefDrafts`, `TestStoppingEverything`.
- **ui:** `TestTheUsualLimits`, `TestABriefFromQuestionsToResults`, `TestTakingOver`, `TestStoppingAndChangingTheBrief`, `TestResultsAreShownAfterOpeningAgain`, `TestTheFlagInAuto`.

## It sends no tokens to MCP servers

- **mcp:** `TestTheTokenGoesAlong`. **servers:** `TestToken`. **app:** `TestATokenStaysWithItsServer`. A server with a token is refused with the reason, and a token is dropped from the settings when the place of the server changes.

## They test Go or a Go library

- **ui:** `TestAnswersLookLikeEveryList` (the lists of huh), `TestOnlyStylesPassTheFilter` and `TestLongTextIsCutWhereNothingBreaks` (around glamour; here nothing that comes out of Markdown can hold a control sign, which the tests with hostile and random Markdown check), `TestALatePathAnswer` (names of files are read at once).
- **agent:** `TestOnlyOneFileKnowsTheLibrary`. **mcp:** `TestOnlyThisPackageKnowsTheLibrary`, `TestTheSystemsProxyIsNotUsed` (this app never reads those variables).
- **cmd/rogue:** `TestHelpInATerminal` (the help has no colours), `TestTheRunnerStaysHidden`, `TestKeepErrorsReachesEveryCommand` (cobra and fang), `TestOutputTakesTurns` (one thread writes).
- **askpass:** `TestASecretNeverPrintsItself` (the compiler refuses to print one, or to forget wiping it), `TestOnlyAContextFromTheOperatorCanAsk` and **app:** `TestAWayToAskEndsWithItsWork` (there are no contexts. Who may ask is an argument, and "nothing in the background asks" checks it).
- **export:** `TestTheFontHasLetters` (no font is included).
- **app:** `TestNothingNamesAnOldMode` (it reads the Go code. A search by hand found old names only where old cases are read).

## They measure

- **app:** `BenchmarkLayOut`. **ui:** `BenchmarkFinding`. "finding is quick" has a limit for the time.

## They are not ported for another reason

- **engine:** `TestSlowLookupsDoNotHang`. The resolver has a time limit of its own. No test holds a lookup back.
- **parse:** the part of `TestLimits` about 30 seconds. Nothing can stop a parser in the middle; the limits on size hold.
- **runner:** `TestAnOldConnectionNeverReplacesANewOne`. Instead: whoever only knocks changes nothing.
- **runner:** `TestRootSomeoneElse` runs, but only as root.
- **mcp:** `TestAServerThatNeverAnswers` and `TestAProgramEndsWithWhatItStarted`, in part. The tests of the engine cover a call that gets no answer, with a made-up server. That a program's children end with the helper was checked by hand.
- **ui:** `TestPathsInOtherPlaces` and `TestMarkdownFollowsTheTheme`. The suggestions are tested for each kind of field in `app`, and `compare/colours.sh` compares Markdown with the Go app.
- **cmd/rogue:** `TestScreensInATerminal`, `TestLiveScreens`, `TestPasswordBoxInATerminal`, `TestTheHelperAlone`. They drive the program in a real terminal. Here the screens are tested as text and in colour, and the program was driven by hand in tmux, with a real sudo password too.

# Pictures of the Go app that are not compared

`internal/ui/testdata` has pictures of 162 screens in three sizes. The tests compare each one with the screen of this app, and `compare/colours.sh` compares the colours. Where this app says something else, such as "not enforced", the test names the two texts. These 28 are left out, and `compare/colours.go` fails if the list is wrong:

- **A VPN file belongs to a tools host here, and its questions differ:** `new-review-vpn`, `new-vpn-file`, `vpn`, `vpn-dropped`, `vpn-file`, `vpn-first`, `vpn-password`, `vpn-review`.
- **The question of a step names the tool first, and the command last:** `plan-step`. "from a goal to done" checks it.
- **Auto cannot be started, so there is no brief and no limit for one:** `alone-old-brief`, `auto`, `away`, `brief`, `brief-allowed`, `brief-goal`, `brief-spend`, `brief-time`, `settings-away`, `settings-away-here`.
- **It has no firewall, so nothing on the network is blocked, and Burp only reads:** `job-blocked`, `server-old-settings`, `server-use`, `settings-server-tools`, `settings-servers`, `settings-servers-reading`, `step-call`, `step-call-open`, `work-servers`. The last ones show a request that goes through Burp; `run-call` and "a call waits for the operator" check the same card with another server.

Where the colours differ on purpose:

- **16 rows about the firewall.** "not enforced" and "none" stand out, and "through Rogue’s firewall" does not.
- **2 rows** in `run-call` and `settings-hosts-empty` in the medium window. One text there is a line longer than the other.
