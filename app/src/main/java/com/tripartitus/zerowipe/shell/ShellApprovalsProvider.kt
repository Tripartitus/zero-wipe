package com.tripartitus.zerowipe.shell

import android.content.ContentProvider
import android.content.ContentValues
import android.database.Cursor
import android.net.Uri
import android.os.Bundle

/**
 * Lets the shell server (uid 2000) read the saved answers. It is the only
 * method the server calls. The store stays in this app.
 */
class ShellApprovalsProvider : ContentProvider() {

    override fun onCreate(): Boolean = true

    override fun call(method: String, arg: String?, extras: Bundle?): Bundle? {
        if (method != ShizukuProtocol.APPROVAL_METHOD) return null
        val context = context ?: return null
        val store = ShellApprovalStore(context)
        val bundle = Bundle()
        bundle.putString(ShizukuProtocol.KEY_APPROVALS, store.raw())
        bundle.putString(
            ShizukuProtocol.KEY_TRANSACT_ENABLED,
            if (store.transactEnabled) "1" else "0",
        )
        return bundle
    }

    override fun query(
        uri: Uri,
        projection: Array<out String>?,
        selection: String?,
        selectionArgs: Array<out String>?,
        sortOrder: String?,
    ): Cursor? = null

    override fun getType(uri: Uri): String? = null

    override fun insert(uri: Uri, values: ContentValues?): Uri? = null

    override fun delete(uri: Uri, selection: String?, selectionArgs: Array<out String>?): Int = 0

    override fun update(
        uri: Uri,
        values: ContentValues?,
        selection: String?,
        selectionArgs: Array<out String>?,
    ): Int = 0
}
