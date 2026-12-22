#pragma once

namespace anyshare::native_windows {

enum class PinOpenMode {
    SharedOplock,
    ExclusiveOplock,
};

enum class PinWaitEvent {
    Completion,
    StopRequested,
    SystemError,
};

enum class PinWaitOutcome {
    Continue,
    StopCleanly,
    StopAfterError,
    StopWithPendingResources,
};

constexpr PinOpenMode PinOpenModeFor(const bool dehydration) {
    return dehydration ? PinOpenMode::ExclusiveOplock : PinOpenMode::SharedOplock;
}

constexpr PinWaitOutcome DecidePinWaitOutcome(
    const PinWaitEvent event,
    const bool overlapped_settled,
    const bool stop_requested) {
    if (!overlapped_settled) {
        return PinWaitOutcome::StopWithPendingResources;
    }
    if (event == PinWaitEvent::SystemError) {
        return PinWaitOutcome::StopAfterError;
    }
    if (event == PinWaitEvent::StopRequested || stop_requested) {
        return PinWaitOutcome::StopCleanly;
    }
    return PinWaitOutcome::Continue;
}

}  // namespace anyshare::native_windows
