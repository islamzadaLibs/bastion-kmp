package az.bastion.util

import az.bastion.domain.model.BastionError

public sealed class BastionResult<out T> {
    public data class Success<T>(val value: T) : BastionResult<T>()
    public data class Failure(val error: BastionError) : BastionResult<Nothing>()

    public val isSuccess: Boolean get() = this is Success
    public val isFailure: Boolean get() = this is Failure

    public fun getOrNull(): T? = (this as? Success)?.value
    public fun errorOrNull(): BastionError? = (this as? Failure)?.error

    public inline fun <R> map(transform: (T) -> R): BastionResult<R> = when (this) {
        is Success -> Success(transform(value))
        is Failure -> this
    }

    public inline fun <R> flatMap(transform: (T) -> BastionResult<R>): BastionResult<R> =
        when (this) {
            is Success -> transform(value)
            is Failure -> this
        }

    public inline fun onSuccess(block: (T) -> Unit): BastionResult<T> {
        if (this is Success) block(value)
        return this
    }

    public inline fun onFailure(block: (BastionError) -> Unit): BastionResult<T> {
        if (this is Failure) block(error)
        return this
    }

    public fun getOrThrow(): T = when (this) {
        is Success -> value
        is Failure -> throw error
    }
}

public inline fun <T> runBastionCatching(
    errorMapper: (Throwable) -> BastionError = { BastionError.CryptoFailure("unknown", it) },
    block: () -> T
): BastionResult<T> = try {
    BastionResult.Success(block())
} catch (e: BastionError) {
    BastionResult.Failure(e)
} catch (e: Throwable) {
    BastionResult.Failure(errorMapper(e))
}
