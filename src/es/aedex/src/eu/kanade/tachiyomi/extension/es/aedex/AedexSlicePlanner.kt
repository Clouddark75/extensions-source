
package eu.kanade.tachiyomi.extension.es.aedex

import kotlin.math.floor

// Reproduces the reader's 8x8 slice plan exactly.
internal class AedexSlicePlanner(
    key: ByteArray,
    width: Int,
    height: Int,
    private val gutter: Int,
) {
    private val seed = hash(key)

    private val columnWidths = boundaries(
        width - gutter * 16,
        COLUMN_SIZE_CONSTANTS,
    )

    private val rowHeights = boundaries(
        height - gutter * 16,
        ROW_SIZE_CONSTANTS,
    )

    private val columns = permutation(COLUMN_PERMUTATION_CONSTANTS)
    private val rows = permutation(ROW_PERMUTATION_CONSTANTS)

    private val inverseColumns = inverse(columns)
    private val inverseRows = inverse(rows)

    private val sourceColumnOffsets = sourceOffsets(
        IntArray(GRID) { columnWidths[columns[it]] },
    )

    private val sourceRowOffsets = sourceOffsets(
        IntArray(GRID) { rowHeights[rows[it]] },
    )

    private val destinationColumnOffsets = destinationOffsets(columnWidths)
    private val destinationRowOffsets = destinationOffsets(rowHeights)

    fun slices(): List<AedexSlice> = buildList(GRID * GRID) {
        for (y in 0 until GRID) {
            for (x in 0 until GRID) {
                val sourceColumn = inverseColumns[x]
                val sourceRow = inverseRows[y]

                add(
                    AedexSlice(
                        sx = sourceColumnOffsets[sourceColumn],
                        sy = sourceRowOffsets[sourceRow],
                        sw = columnWidths[x],
                        sh = rowHeights[y],
                        dx = destinationColumnOffsets[x],
                        dy = destinationRowOffsets[y],
                    ),
                )
            }
        }
    }

    private fun boundaries(
        total: Int,
        constants: IntArray,
    ): IntArray {
        val sizes = IntArray(GRID)
        val base = total ushr 3
        var remaining = total

        for (i in 0 until GRID - 1) {
            val random = mix(seed, constants[i]).toDouble() / UINT_RANGE
            val variation = floor((random * 0.7 - 0.35) * base + 0.5).toInt()

            val minimum = MIN_TILE
            val maximum = remaining - MIN_TILE * (GRID - 1 - i)

            val size = (base + variation)
                .coerceAtLeast(minimum)
                .coerceAtMost(maximum)
                .coerceAtLeast(minimum)

            sizes[i] = size
            remaining -= size
        }

        sizes[GRID - 1] = remaining
        return sizes
    }

    private fun permutation(constants: IntArray): IntArray {
        val order = IntArray(GRID) { it }

        for (i in GRID - 1 downTo 1) {
            val random = mix(seed, constants[GRID - 1 - i])
            val j = ((random.toDouble() / UINT_RANGE) * (i + 1)).toInt()

            order[i] = order[j].also {
                order[j] = order[i]
            }
        }

        return order
    }

    private fun sourceOffsets(sizes: IntArray): IntArray {
        val offsets = IntArray(GRID)
        var position = gutter

        for (i in 0 until GRID) {
            offsets[i] = position
            position += sizes[i] + gutter * 2
        }

        return offsets
    }

    private fun destinationOffsets(sizes: IntArray): IntArray {
        val offsets = IntArray(GRID)
        var position = 0

        for (i in 0 until GRID) {
            offsets[i] = position
            position += sizes[i]
        }

        return offsets
    }

    private fun inverse(order: IntArray): IntArray {
        val result = IntArray(GRID)

        for (i in order.indices) {
            result[order[i]] = i
        }

        return result
    }

    private fun hash(key: ByteArray): Int {
        var result = 0

        for (byte in key) {
            result = result * 31 + (byte.toInt() and 0xFF)
        }

        return result
    }

    private fun mix(seed: Int, constant: Int): Long {
        var value = seed + constant
        value = (value xor (value ushr 15)) * (value or 1)
        value = value xor (
            value + (value xor (value ushr 7)) * (value or 61)
            )
        value = value xor (value ushr 14)

        return value.toLong() and UINT_MASK
    }

    companion object {
        private const val GRID = 8
        private const val MIN_TILE = 16

        private const val UINT_RANGE = 4294967296.0
        private const val UINT_MASK = 0xFFFFFFFFL

        private val COLUMN_SIZE_CONSTANTS = intArrayOf(
            1831565813,
            -631835670,
            1199730143,
            -1263671340,
            567894473,
            -1895507010,
            -63941197,
        )

        private val ROW_SIZE_CONSTANTS = intArrayOf(
            1767624616,
            -695776867,
            1135788946,
            -1327612537,
            503953276,
            -1959448207,
            -127882394,
        )

        private val COLUMN_PERMUTATION_CONSTANTS = intArrayOf(
            1703683419,
            -759718064,
            1071847749,
            -1391553734,
            440012079,
            -2023389404,
            -191823591,
        )

        private val ROW_PERMUTATION_CONSTANTS = intArrayOf(
            1639742222,
            -823659261,
            1007906552,
            -1455494931,
            376070882,
            -2087330601,
            -255764788,
        )
    }
}

internal data class AedexSlice(
    val sx: Int,
    val sy: Int,
    val sw: Int,
    val sh: Int,
    val dx: Int,
    val dy: Int,
)
