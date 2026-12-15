// Vendored from RikkaApps/Shizuku-API, MIT License.
// See third_party/shizuku-api/LICENSE in this repository.
package moe.shizuku.server;

import android.os.Bundle;

interface IShizukuApplication {

    oneway void bindApplication(in Bundle data) = 1;

    oneway void dispatchRequestPermissionResult(int requestCode, in Bundle data) = 2;

    // Sui only
    void showPermissionConfirmation(int requestUid, int requestPid, in String requestPackageName, int requestCode) = 10000;
}
