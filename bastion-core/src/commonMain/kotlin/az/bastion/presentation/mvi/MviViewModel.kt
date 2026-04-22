package az.bastion.presentation.mvi

import az.bastion.util.DispatcherProvider
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.channels.BufferOverflow
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.receiveAsFlow
import kotlin.coroutines.CoroutineContext

public abstract class MviViewModel<I, S, E>(
    initialState: S,
    dispatchers: DispatcherProvider
) {
    private val job = SupervisorJob()
    protected val scope: CoroutineScope = CoroutineScope(job + dispatchers.main)

    private val _state = MutableStateFlow(initialState)
    public val state: StateFlow<S> = _state.asStateFlow()

    private val _effects = Channel<E>(capacity = Channel.BUFFERED, onBufferOverflow = BufferOverflow.DROP_OLDEST)
    public val effects: kotlinx.coroutines.flow.Flow<E> = _effects.receiveAsFlow()

    public abstract fun handle(intent: I)

    protected fun updateState(transform: (S) -> S) {
        _state.value = transform(_state.value)
    }

    protected fun emitEffect(effect: E) {
        _effects.trySend(effect)
    }

    public open fun clear() {
        job.cancel()
    }

    protected val currentState: S get() = _state.value
    protected val coroutineContext: CoroutineContext get() = job
}
