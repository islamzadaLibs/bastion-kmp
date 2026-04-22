package az.bastion.util

import az.bastion.domain.model.BastionError
import io.kotest.matchers.shouldBe
import kotlin.test.Test

class BastionResultTest {

    @Test
    fun `map transforms success value`() {
        val result = BastionResult.Success(10).map { it * 2 }
        (result as BastionResult.Success).value shouldBe 20
    }

    @Test
    fun `map propagates failure untouched`() {
        val err = BastionError.ConfigurationError("bad")
        val result: BastionResult<Int> = BastionResult.Failure(err)
        val mapped = result.map { it + 1 }
        (mapped as BastionResult.Failure).error shouldBe err
    }

    @Test
    fun `flatMap chains successes`() {
        val result = BastionResult.Success(5)
            .flatMap { BastionResult.Success(it * 2) }
            .flatMap { BastionResult.Success(it + 1) }
        (result as BastionResult.Success).value shouldBe 11
    }

    @Test
    fun `flatMap short-circuits on failure`() {
        val err = BastionError.ConfigurationError("x")
        val result = BastionResult.Success(1)
            .flatMap<Int> { BastionResult.Failure(err) }
            .flatMap<Int> { BastionResult.Success(999) }
        (result as BastionResult.Failure).error shouldBe err
    }

    @Test
    fun `runBastionCatching wraps thrown exceptions`() {
        val result = runBastionCatching { error("boom") }
        result.isFailure shouldBe true
    }

    @Test
    fun `runBastionCatching returns success for normal completion`() {
        val result = runBastionCatching { 42 }
        (result as BastionResult.Success).value shouldBe 42
    }
}
