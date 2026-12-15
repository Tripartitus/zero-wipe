// Vendored from RikkaApps/Shizuku-API, MIT License.
// See third_party/shizuku-api/LICENSE in this repository.
package moe.shizuku.server;

interface IShizukuServiceConnection {

    oneway void connected(IBinder service);

    oneway void died();
}
