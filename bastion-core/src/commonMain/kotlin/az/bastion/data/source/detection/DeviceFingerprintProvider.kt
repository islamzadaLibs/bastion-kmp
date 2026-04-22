package az.bastion.data.source.detection

public expect class DeviceFingerprintProvider() {
    public suspend fun fingerprint(): String
}
