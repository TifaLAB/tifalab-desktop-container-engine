using System;
using System.Diagnostics;
using System.IO;
using System.Windows.Forms;

internal static class TifaLabContainerEngineLauncher
{
    [STAThread]
    private static int Main(string[] args)
    {
        string baseDir = AppDomain.CurrentDomain.BaseDirectory.TrimEnd('\\');
        string coreExe = Path.Combine(baseDir, "app", "bin", "TifaLAB_Container_Engine_Core.exe");
        if (!File.Exists(coreExe))
        {
            MessageBox.Show(
                "Core runtime not found:\n" + coreExe + "\n\nKeep the 'app' folder next to TifaLAB_Container_Engine.exe.",
                "TifaLAB Container Engine",
                MessageBoxButtons.OK,
                MessageBoxIcon.Error
            );
            return 1;
        }

        var psi = new ProcessStartInfo();
        psi.FileName = coreExe;
        psi.WorkingDirectory = Path.Combine(baseDir, "app", "bin");
        psi.UseShellExecute = false;
        psi.CreateNoWindow = true;
        psi.EnvironmentVariables["TIFALAB_PORTABLE_ROOT"] = baseDir;

        var quoted = new string[args.Length];
        for (int i = 0; i < args.Length; i++)
        {
            quoted[i] = "\"" + args[i].Replace("\\", "\\\\").Replace("\"", "\\\"") + "\"";
        }
        psi.Arguments = string.Join(" ", quoted);

        using (var proc = Process.Start(psi))
        {
            return proc == null ? 2 : 0;
        }
    }
}
