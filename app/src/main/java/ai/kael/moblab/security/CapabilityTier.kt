package ai.kael.moblab.security

enum class CapabilityTier(val label: String) {
    T0("T0 Passive"),
    T1("T1 Root Scan"),
    T2("T2 Monitor"),
    T3("T3 Injection"),
    T4("T4 USB Radio");

    companion object {
        fun resolve(rootStatus: RootStatus, usbState: UsbRadioState): CapabilityTier = when {
            usbState is UsbRadioState.T4Bound -> T4
            rootStatus is RootStatus.RootedReady -> T1
            rootStatus is RootStatus.RootedPartial && "iw" in rootStatus.availableBinaries -> T1
            else -> T0
        }
    }
}
