package hostenv

// Confined: this process is Shentu as its own account, run by `shentu
// --confine` where OpenRC runs its services, holding CAP_DAC_READ_SEARCH:
// it reads what root reads. main sets it once, at start, after it read
// /proc/self/status back. Never on other systems.
var Confined bool
