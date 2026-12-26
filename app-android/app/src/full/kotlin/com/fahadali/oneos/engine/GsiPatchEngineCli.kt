package com.fahadali.oneos.engine

import com.fahadali.oneos.core.model.SystemFamily
import com.fahadali.oneos.core.patch.GsiImageInspector
import com.fahadali.oneos.core.patch.GsiPatchOrchestrator
import com.fahadali.oneos.core.patch.PatchRefusedException
import java.io.File
import java.util.Locale
import kotlin.system.exitProcess

/**
 * Headless root CLI invoked by `switcher/assets/oneos_engine.sh` via `app_process64`
 * inside an isolated mount namespace. Inspects the mounted GSI image, extracts APEX
 * payloads, applies OneOS's safety guards and Samsung compatibility patches directly
 * to the guest image's own framework jars and native binaries, and emits progress
 * lines on stdout using the `@@STEP` protocol consumed by `RootReply` / `PrepareJob`.
 *
 * Args: `<mntRoot> <outDir> <workDir> <hostSdk> <hostOneUi> <familyOverride|auto>`
 */
object GsiPatchEngineCli {
    @JvmStatic
    fun main(args: Array<String>) {
        if (args.size != 6) {
            System.out.println("@@REFUSED GsiPatchEngineCli takes 6 arguments, got ${args.size}")
            exitProcess(3)
        }
        val mntRoot = File(args[0])
        val outDir = File(args[1])
        val workDir = File(args[2])
        val hostSdk = args[3].toIntOrNull() ?: 37
        val hostOneUi = args[4].toIntOrNull() ?: 0
        val famArg = args[5].trim().lowercase(Locale.ROOT)
        val familyOverride = if (famArg.isEmpty() || famArg == "auto") {
            null
        } else {
            SystemFamily.entries.firstOrNull { it.name.equals(famArg, ignoreCase = true) }
        }

        try {
            val out = GsiPatchOrchestrator.run(
                mntRoot = mntRoot,
                outDir = outDir,
                workDir = workDir,
                hostSdk = hostSdk,
                hostOneUi = hostOneUi,
                familyOverride = familyOverride,
            ) { pct, msg ->
                System.out.println("@@STEP [$pct%] $msg")
                System.out.flush()
            }
            for (w in out.warnings) {
                System.out.println("@@INFO $w")
            }
            val insp = out.inspection
            val gmsHideable = if (out.overlayGms) "1" else "0"
            val a17OnA16 = if (out.a17OnA16Ready) "1" else "0"
            val buildHex = toHex(insp.buildId.ifBlank { "Custom" }.take(64))
            val nameHex = toHex(insp.detectedName.ifBlank { "Custom GSI" }.take(64))
            val metaLine = "${insp.sdk} ${insp.family.name.lowercase(Locale.ROOT)} $gmsHideable $a17OnA16 $buildHex $nameHex\n"
            File(outDir, "engine_meta.txt").writeText(metaLine, Charsets.UTF_8)
            System.out.flush()
            exitProcess(0)
        } catch (e: GsiImageInspector.InvalidGsiException) {
            System.out.println("@@REFUSED ${e.message?.replace('\n', ' ').orEmpty()}")
            System.out.flush()
            exitProcess(2)
        } catch (e: PatchRefusedException) {
            System.out.println("@@REFUSED ${e.message?.replace('\n', ' ').orEmpty()}")
            System.out.flush()
            exitProcess(2)
        } catch (t: Throwable) {
            val msg = "${t.javaClass.simpleName}: ${t.message?.replace('\n', ' ').orEmpty()}"
            System.out.println("@@FAILED $msg")
            t.printStackTrace(System.err)
            System.out.flush()
            exitProcess(4)
        }
    }

    private fun toHex(s: String): String =
        s.toByteArray(Charsets.UTF_8).joinToString("") { "%02x".format(it) }.ifEmpty { "2d" }
}
