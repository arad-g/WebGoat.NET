using System;
using System.IO;
using System.Runtime.Serialization.Formatters.Binary;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using WebGoatCore.Models;

namespace WebGoatCore.Controllers
{
    /// <summary>
    /// Lesson: Insecure Deserialization (BinaryFormatter) — demonstrates RCE via deserialization.
    /// BinaryFormatter is unsafe: it reconstructs arbitrary types and invokes logic during deserialization.
    /// </summary>
    [AllowAnonymous]
    public class DeserializationController : Controller
    {
        [HttpGet]
        public IActionResult Index()
        {
            return View();
        }

        /// <summary>
        /// VULNERABLE: Deserializes untrusted input with BinaryFormatter.
        /// An attacker can send a serialized gadget (e.g. from ysoserial.net or our DeserializationGadget)
        /// to execute arbitrary code when the server calls Deserialize().
        /// </summary>
        [HttpPost]
        public IActionResult Deserialize([FromForm] string? payload)
        {
            if (string.IsNullOrWhiteSpace(payload))
            {
                TempData["DeserializationMessage"] = "Please provide a Base64-encoded payload.";
                TempData["DeserializationSuccess"] = false;
                return RedirectToAction(nameof(Index));
            }

            try
            {
                byte[] bytes = Convert.FromBase64String(payload.Trim());
                using var stream = new MemoryStream(bytes);

#pragma warning disable SYSLIB0011 // BinaryFormatter is obsolete and insecure — intentional for this lesson
                var formatter = new BinaryFormatter();
                object? obj = formatter.Deserialize(stream);
#pragma warning restore SYSLIB0011

                TempData["DeserializationMessage"] = $"Deserialized type: {obj?.GetType().FullName ?? "null"}";
                TempData["DeserializationSuccess"] = true;
            }
            catch (Exception ex)
            {
                TempData["DeserializationMessage"] = "Deserialization failed: " + ex.Message;
                TempData["DeserializationSuccess"] = false;
            }

            return RedirectToAction(nameof(Index));
        }

        /// <summary>
        /// Helper for the lesson: generates a Base64 payload for DeserializationGadget
        /// so students can try the attack (e.g. command "calc" or "open -a Calculator").
        /// </summary>
        [HttpPost]
        public IActionResult GeneratePayload([FromForm] string? command, [FromForm] string? arguments)
        {
            if (string.IsNullOrWhiteSpace(command))
            {
                TempData["PayloadMessage"] = "Enter a command (e.g. calc, or on macOS: open -a Calculator).";
                return RedirectToAction(nameof(Index));
            }

            try
            {
                var gadget = new DeserializationGadget
                {
                    Command = command.Trim(),
                    Arguments = arguments?.Trim() ?? string.Empty
                };

                using var stream = new MemoryStream();
#pragma warning disable SYSLIB0011
                new BinaryFormatter().Serialize(stream, gadget);
#pragma warning restore SYSLIB0011
                string base64 = Convert.ToBase64String(stream.ToArray());

                TempData["GeneratedPayload"] = base64;
                TempData["PayloadMessage"] = "Payload generated. Submit it in the form above to trigger deserialization.";
            }
            catch (Exception ex)
            {
                TempData["PayloadMessage"] = "Failed to generate payload: " + ex.Message;
            }

            return RedirectToAction(nameof(Index));
        }
    }
}
