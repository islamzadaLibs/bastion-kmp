package az.bastion.util

public interface BastionLogger {
    public fun debug(tag: String, message: String)
    public fun info(tag: String, message: String)
    public fun warn(tag: String, message: String, cause: Throwable? = null)
    public fun error(tag: String, message: String, cause: Throwable? = null)
}

public object NoOpLogger : BastionLogger {
    override fun debug(tag: String, message: String) {}
    override fun info(tag: String, message: String) {}
    override fun warn(tag: String, message: String, cause: Throwable?) {}
    override fun error(tag: String, message: String, cause: Throwable?) {}
}
