using System;
using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Threading;

namespace SMBLibrary
{
    internal static class RaceTrace
    {
        private static readonly bool s_enabled =
            String.Equals(Environment.GetEnvironmentVariable("SMBLIBRARY_RACE_TRACE"), "1", StringComparison.Ordinal);

        internal static bool Enabled
        {
            get
            {
                return s_enabled;
            }
        }

        internal static void Log(string category, string message)
        {
            if (!s_enabled)
            {
                return;
            }

            Console.WriteLine(
                "[SMBLibraryTrace {0} #{1} T{2} {3}] {4}",
                DateTime.UtcNow.ToString("HH:mm:ss.fffffff"),
                Stopwatch.GetTimestamp(),
                Thread.CurrentThread.ManagedThreadId,
                category,
                message);
        }

        internal static string Id(object value)
        {
            if (value == null)
            {
                return "null";
            }

            return RuntimeHelpers.GetHashCode(value).ToString("X8");
        }
    }
}
