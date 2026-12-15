package com.tripartitus.zerowipe.shell;

/** Constants copied from the current Shizuku-API contract. */
public final class ShizukuProtocol {

    private ShizukuProtocol() {
    }

    public static final String DESCRIPTOR = "moe.shizuku.server.IShizukuService";
    public static final int SERVER_VERSION = 12;
    public static final int SERVER_PATCH_VERSION = 0;

    // The released v13 client writes 18, the AIDL declares 17, older clients use 14.
    public static final int TRANSACTION_ATTACH_V13 = 18;
    public static final int TRANSACTION_ATTACH_AIDL = 17;
    public static final int TRANSACTION_ATTACH_LEGACY = 14;

    // The Shizuku client sends this raw transaction for every binder call it forwards.
    // The payload is [target binder][code][flags, api 13+][call data].
    public static final int TRANSACTION_TRANSACT_REMOTE = 1;

    public static final String KEY_PACKAGE = "shizuku:attach-package-name";
    public static final String KEY_API_VERSION = "shizuku:attach-api-version";

    public static final String KEY_REPLY_UID = "shizuku:attach-reply-uid";
    public static final String KEY_REPLY_VERSION = "shizuku:attach-reply-version";
    public static final String KEY_REPLY_PATCH = "shizuku:attach-reply-patch-version";
    public static final String KEY_REPLY_SECONTEXT = "shizuku:attach-reply-secontext";
    public static final String KEY_REPLY_GRANTED = "shizuku:attach-reply-permission-granted";
    public static final String KEY_REPLY_RATIONALE =
            "shizuku:attach-reply-should-show-request-permission-rationale";
    public static final String KEY_PERMISSION_REPLY_ALLOWED =
            "shizuku:request-permission-reply-allowed";

    public static final String EXTRA_BINDER =
            "moe.shizuku.privileged.api.intent.extra.BINDER";
    public static final String METHOD_SEND_BINDER = "sendBinder";

    public static final String TEST_CLIENT_PACKAGE =
            "com.tripartitus.zerowipe.testclient";

    // Phase 1: the approval store and the approval prompt.
    public static final String APPROVAL_AUTHORITY = "com.tripartitus.zerowipe.shell";
    public static final String APPROVAL_METHOD = "approvals";
    public static final String KEY_APPROVALS = "approvals";
    public static final String KEY_TRANSACT_ENABLED = "transact_enabled";
    public static final String APPROVAL_ACTIVITY =
            "com.tripartitus.zerowipe/.ShellApprovalActivity";
    public static final String EXTRA_APPROVAL_PACKAGE = "zerowipe.shell.PACKAGE";
    public static final String EXTRA_APPROVAL_UID = "zerowipe.shell.UID";

    public static final String SERVER_PACKAGE = "com.tripartitus.zerowipe";
    public static final String SERVER_MAIN =
            "com.tripartitus.zerowipe.shell.ServerMain";
    public static final String SERVER_NICE_NAME = "zerowipe_shell";

    public static final String WORK_DIR = "/data/local/tmp/zerowipe";
    public static final String LOCK_FILE = WORK_DIR + "/server.lock";
    public static final String PID_FILE = WORK_DIR + "/server.pid";
    public static final String STATE_FILE = WORK_DIR + "/server.state";
    public static final String LOG_FILE = WORK_DIR + "/server.log";
    public static final int LOG_LINES = 200;
    public static final String START_LOG = WORK_DIR + "/start.log";
    public static final String SHELL_DEX = WORK_DIR + "/shell.dex";
}
