/*
 * ZeroWipe 4.7 -- display formatting helpers for threat-list UI.
 * Copyright (C) 2026 Tripartitus
 *
 * This program is free software: you can redistribute it and/or modify it under
 * the terms of the GNU Affero General Public License as published by the Free
 * Software Foundation, either version 3 of the License, or (at your option) any
 * later version. See LICENSE.
 */
package com.tripartitus.zerowipe

import java.text.DateFormat
import java.time.LocalDate
import java.time.format.DateTimeFormatter
import java.util.Date
import java.util.Locale

object ThreatFormat {
    fun listDate(iso: String): String {
        return try {
            val date = LocalDate.parse(iso)
            DateTimeFormatter.ofPattern("d MMM yyyy", Locale.getDefault()).format(date)
        } catch (e: Exception) {
            iso
        }
    }

    fun dateTime(millis: Long): String =
        DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT)
            .format(Date(millis))
}
