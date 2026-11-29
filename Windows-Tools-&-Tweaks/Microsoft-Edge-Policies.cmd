:: ================================================================================================================
::                                        Microsoft Edge Policies
:: ================================================================================================================

:: ----------------------------------------------------------------------------------------------------------------
::                                  Microsoft Edge Policies - Appearance
:: ----------------------------------------------------------------------------------------------------------------

:: Show home button
reg add "HKLM\Software\Policies\Microsoft\Edge" /v "ShowHomeButton" /t REG_DWORD /d "1" /f

:: Ask before closing a browser window with multiple tabs
reg add "HKLM\Software\Policies\Microsoft\Edge" /v "AskBeforeCloseEnabled" /t REG_DWORD /d "1" /f

:: ----------------------------------------------------------------------------------------------------------------
::                                  Microsoft Edge Policies - Privacy, search, and services
:: ----------------------------------------------------------------------------------------------------------------

:: Microsoft Edge Policies - Block third-party cookies
reg add "HKLM\Software\Policies\Microsoft\Edge" /v "BlockThirdPartyCookies" /t REG_DWORD /d "1" /f

:: Turn off required and optional diagnostic data collection
reg add "HKLM\Software\Policies\Microsoft\Edge" /v "DiagnosticData" /t REG_DWORD /d "0" /f

:: Disable allowing recommendations and promotional notifications from Microsoft Edge
reg add "HKLM\Software\Policies\Microsoft\Edge" /v "ShowRecommendationsEnabled" /t REG_DWORD /d "0" /f

:: Disable allowing personalization of ads, Microsoft Edge, search, news and other Microsoft services
reg add "HKLM\Software\Policies\Microsoft\Edge" /v "PersonalizationReportingEnabled" /t REG_DWORD /d "0" /f

:: Disable Shopping Assistant
reg add "HKLM\Software\Policies\Microsoft\Edge" /v "EdgeShoppingAssistantEnabled" /t REG_DWORD /d "0" /f

:: -----------------------------------------------------------------------------------------------------------------
::                                   Microsoft Edge Policies - Profiles
:: -----------------------------------------------------------------------------------------------------------------

:: Disable showing Microsoft Rewards experience and notifications
reg add "HKLM\Software\Policies\Microsoft\Edge" /v "ShowMicrosoftRewards" /t REG_DWORD /d "0" /f

:: Disable sharing browsing data with other Windows features
reg add "HKLM\Software\Policies\Microsoft\Edge" /v "LocalBrowserDataShareEnabled" /t REG_DWORD /d "0" /f


:: -----------------------------------------------------------------------------------------------------------------
::                                   Microsoft Edge Policies - Passwords and autofill
:: -----------------------------------------------------------------------------------------------------------------

:: Disable offer to save passwords
reg add "HKLM\Software\Policies\Microsoft\Edge" /v "PasswordManagerEnabled" /t REG_DWORD /d "0" /f

:: -----------------------------------------------------------------------------------------------------------------
::                                   Microsoft Edge Policies - Downloads
:: -----------------------------------------------------------------------------------------------------------------

:: Set Download Directory
reg add "HKLM\Software\Policies\Microsoft\Edge" /v "DownloadDirectory" /t REG_SZ /d "Z:\" /f

:: -----------------------------------------------------------------------------------------------------------------
::                                   Microsoft Edge Policies - System
:: -----------------------------------------------------------------------------------------------------------------

:: Disable continuing to run background apps when Microsoft Edge is closed
reg add "HKLM\Software\Policies\Microsoft\Edge" /v "BackgroundModeEnabled" /t REG_DWORD /d "0" /f

:: Enable Hardware/Graphics Acceleration
reg add "HKLM\Software\Policies\Microsoft\Edge" /v "HardwareAccelerationModeEnabled" /t REG_DWORD /d "1" /f

:: -----------------------------------------------------------------------------------------------------------------
::                                   Microsoft Edge Policies - Performance
:: -----------------------------------------------------------------------------------------------------------------

:: Disable Startup Boost
reg add "HKLM\Software\Policies\Microsoft\Edge" /v "StartupBoostEnabled" /t REG_DWORD /d "0" /f

:: Enable Sleeping Tabs
reg add "HKLM\Software\Policies\Microsoft\Edge" /v "SleepingTabsEnabled" /t REG_DWORD /d "1" /f

:: Set Sleeping Tabs timeout to 30 seconds
reg add "HKLM\Software\Policies\Microsoft\Edge" /v "SleepingTabsTimeout" /t REG_DWORD /d "30" /f

:: Block Sleeping Tabs for given URLs
reg add "HKLM\Software\Policies\Microsoft\Edge\SleepingTabsBlockedForUrls" /v "1" /t REG_SZ /d "[*.]mega.io" /f

:: ------------------------------------------------------------------------------------------------------------------
::                                   Microsoft Edge Policies - PDF Reader
:: ------------------------------------------------------------------------------------------------------------------

:: Disable allowing notifications to set Microsoft Edge as default PDF reader
reg add "HKLM\Software\Policies\Microsoft\Edge" /v "ShowPDFDefaultRecommendationsEnabled" /t REG_DWORD /d "0" /f

:: Disable Adobe Acrobat subscription button in PDF viewer
reg add "HKLM\Software\Policies\Microsoft\Edge" /v "ShowAcrobatSubscriptionButton" /t REG_DWORD /d "0" /f

:: ----------------------------------------------------------------------------------------------------------------
::                                  Microsoft Edge Policies - Security
:: ----------------------------------------------------------------------------------------------------------------

:: Enable Typosquatting Checker
reg add "HKLM\Software\Policies\Microsoft\Edge" /v "TyposquattingCheckerEnabled" /t REG_DWORD /d "1" /f

:: Enable Scareware Blocker
reg add "HKLM\Software\Policies\Microsoft\Edge" /v "ScarewareBlockerProtectionEnabled" /t REG_DWORD /d "1" /f

:: ------------------------------------------------------------------------------------------------------------------
::                                   Microsoft Edge Policies - Additional
:: ------------------------------------------------------------------------------------------------------------------
:: Disable launching Microsoft Edge on Windows startup
reg add "HKLM\Software\Policies\Microsoft\Edge" /v "LaunchEdgeOnWindowsStartupEnabled" /t REG_DWORD /d "0" /f

:: Disable showing content promoting the Microsoft Edge Insider channels on the About Microsoft Edge settings page
reg add "HKLM\Software\Policies\Microsoft\Edge" /v "MicrosoftEdgeInsiderPromotionEnabled" /t REG_DWORD /d "0" /f

:: =================================================================================================================
:: End Microsoft Edge Policies
:: =================================================================================================================
