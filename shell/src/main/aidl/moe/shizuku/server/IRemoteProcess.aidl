// Vendored from RikkaApps/Shizuku-API, MIT License.
// See third_party/shizuku-api/LICENSE in this repository.
package moe.shizuku.server;

import android.os.ParcelFileDescriptor;

interface IRemoteProcess {

    ParcelFileDescriptor getOutputStream();

    ParcelFileDescriptor getInputStream();

    ParcelFileDescriptor getErrorStream();

    int waitFor();

    int exitValue();

    void destroy();

    boolean alive();

    boolean waitForTimeout(long timeout, String unit);
}
