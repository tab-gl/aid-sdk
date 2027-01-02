package cc.acebase.aceid

import kotlin.math.round

/** Dependency-free shared retryable-status and RFC 7231 Retry-After rules. */
object AceIDHttpPolicy {
    private val deltaSeconds = Regex("\\d+(?:\\.\\d+)?")
    private val httpDate = Regex(
        "^(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun), (\\d{2}) (Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) " +
            "(\\d{4}) (\\d{2}):(\\d{2}):(\\d{2}) GMT$",
    )
    private val months = listOf("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")

    fun isRetryableStatus(status: Int): Boolean =
        status == 408 || status == 425 || status == 429 ||
            status in 500..599 && status != 501 && status != 505

    /** Returns milliseconds, or null for a missing, negative or malformed value. */
    fun parseRetryAfterMs(raw: String?, nowMs: Long): Long? {
        val value = raw?.trim() ?: return null
        if (value.isEmpty()) return null
        if (deltaSeconds.matches(value)) {
            val seconds = value.toDoubleOrNull() ?: return null
            if (!seconds.isFinite() || seconds < 0) return null
            val milliseconds = round(seconds * 1000)
            if (!milliseconds.isFinite() || milliseconds > Long.MAX_VALUE.toDouble()) return null
            return milliseconds.toLong()
        }
        if (!value.any { it.isLetter() }) return null
        val match = httpDate.matchEntire(value) ?: return null
        val day = match.groupValues[1].toIntOrNull() ?: return null
        val month = months.indexOf(match.groupValues[2]) + 1
        if (month == 0) return null
        val year = match.groupValues[3].toIntOrNull() ?: return null
        val hour = match.groupValues[4].toIntOrNull() ?: return null
        val minute = match.groupValues[5].toIntOrNull() ?: return null
        val second = match.groupValues[6].toIntOrNull() ?: return null
        if (day !in 1..daysInMonth(year, month) || hour > 23 || minute > 59 || second > 59) return null
        val dateMs = daysFromCivil(year, month, day) * 86_400_000L + hour * 3_600_000L + minute * 60_000L + second * 1000L
        return if (dateMs <= nowMs) 0 else dateMs - nowMs
    }

    private fun daysInMonth(year: Int, month: Int): Int = when (month) {
        2 -> if (year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)) 29 else 28
        4, 6, 9, 11 -> 30
        else -> 31
    }

    /** Howard Hinnant's civil-calendar conversion, with floor division for early years. */
    private fun daysFromCivil(year: Int, month: Int, day: Int): Long {
        val adjustedYear = year - if (month <= 2) 1 else 0
        val era = floorDiv(adjustedYear, 400)
        val yearOfEra = adjustedYear - era * 400
        val shiftedMonth = month + if (month > 2) -3 else 9
        val dayOfYear = (153 * shiftedMonth + 2) / 5 + day - 1
        val dayOfEra = yearOfEra * 365 + yearOfEra / 4 - yearOfEra / 100 + dayOfYear
        return era * 146_097L + dayOfEra - 719_468L
    }

    private fun floorDiv(value: Int, divisor: Int): Int =
        if (value >= 0) value / divisor else (value - divisor + 1) / divisor
}
