using ClosedXML.Excel;
using HtmlAgilityPack;
using Microsoft.Graph.Models.CallRecords;
using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using System.Xml;

namespace FSTECParser
{
    public class Program
    {
        static async Task Main(string[] args)
        {
            string inputFilePath = @"E:\fstak\input.xlsx"; // Путь к входному файлу
            string outputFilePath = @"E:\fstak\output.xlsx"; // Путь к выходному файлу

            var parser = new FSTECParser();
            await parser.ProcessAsync(inputFilePath, outputFilePath);

            Console.WriteLine("Парсинг завершен. Результаты сохранены в " + outputFilePath);
        }
    }

    public class ComponentInfo
    {
        public string Name { get; set; }
        public string Version { get; set; }
    }

    public class VulnerabilityInfo
    {
        public string BduId { get; set; }
        public string Url { get; set; }
        public string SoftwareName { get; set; }
        public string SoftwareVersion { get; set; }
    }

    public class FSTECParser
    {
        private readonly HttpClient _httpClient;

        public FSTECParser()
        {
            // Настраиваем обработчик для обхода проблем с SSL-сертификатом
            var handler = new HttpClientHandler
            {
                // Принимать все сертификаты (в том числе самоподписанные 
                // и от недоверенных ЦС)
                ServerCertificateCustomValidationCallback =
                    (HttpRequestMessage request, X509Certificate2 certificate,
                     X509Chain chain, SslPolicyErrors sslErrors) =>
                    {
                        // Возвращаем true — принимаем любой сертификат
                        return true;
                    }
            };

            _httpClient = new HttpClient(handler);

            // Принудительно включаем TLS 1.2 и TLS 1.3
            ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12 | SecurityProtocolType.Tls13;

            _httpClient.DefaultRequestHeaders.Add("User-Agent",
     "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0.0.0 Safari/537.36 Edg/149.0.0.0");
            _httpClient.DefaultRequestHeaders.Add("Accept",
                "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8");
            _httpClient.Timeout = TimeSpan.FromSeconds(30);
        }


        public async Task ProcessAsync(string inputFilePath, string outputFilePath)
        {
            // 1. Читаем компоненты из Excel
            var components = ReadComponentsFromExcel(inputFilePath);
            Console.WriteLine($"Загружено {components.Count} компонентов из файла");

            var results = new List<ResultRow>();

            // 2. Для каждого компонента ищем на сайте ФСТЭК
            for (int i = 0; i < components.Count; i++)
            {
                var component = components[i];
                Console.WriteLine($"[{i + 1}/{components.Count}] Обработка: {component.Name} (версия: {component.Version})");

                try
                {
                    var vulnerabilities = await SearchVulnerabilitiesAsync(component);

                    foreach (var vuln in vulnerabilities)
                    {
                        var result = new ResultRow
                        {
                            ComponentName = component.Name,
                            ComponentVersion = component.Version,
                            BduId = vuln.BduId,
                            Url = vuln.Url,
                            FstecSoftwareName = vuln.SoftwareName,
                            FstecVersion = vuln.SoftwareVersion
                        };

                        // Проверяем, попадает ли версия в диапазон
                        if (IsVersionInRange(component.Version, vuln.SoftwareVersion))
                        {
                            result.IsMatch = true;
                        }

                        results.Add(result);
                    }

                    // Задержка чтобы не перегружать сервер
                    await Task.Delay(1000);
                }
                catch (Exception ex)
                {
                    Console.WriteLine($"Ошибка при обработке {component.Name}: {ex.Message}");
                }
            }

            // 3. Записываем результаты в Excel
            WriteResultsToExcel(results, outputFilePath);
        }

        private List<ComponentInfo> ReadComponentsFromExcel(string filePath)
        {
            var components = new List<ComponentInfo>();

            using (var workbook = new XLWorkbook(filePath))
            {
                var worksheet = workbook.Worksheet(1);
                var rows = worksheet.RowsUsed().Skip(1); // Пропускаем заголовок

                foreach (var row in rows)
                {
                    var name = row.Cell(1).GetValue<string>();
                    var version = row.Cell(2).GetValue<string>();

                    if (!string.IsNullOrWhiteSpace(name))
                    {
                        // Заменяем "-" на " " в наименовании
                        name = name.Replace("-", " ").Trim();

                        components.Add(new ComponentInfo
                        {
                            Name = name,
                            Version = version?.Trim() ?? ""
                        });
                    }
                }
            }

            return components;
        }

        private async Task<List<VulnerabilityInfo>> SearchVulnerabilitiesAsync(ComponentInfo component)
        {
            var vulnerabilities = new List<VulnerabilityInfo>();

            // Поиск на сайте ФСТЭК через AJAX
            string searchUrl = $"https://bdu.fstec.ru/vul?ajax=vuls&search={Uri.EscapeDataString(component.Name)}";

            var request = new HttpRequestMessage(HttpMethod.Get, searchUrl);
            request.Headers.Add("X-Requested-With", "XMLHttpRequest"); // AJAX-запрос

            //слишком быстро чиатет ответ
            var response = await _httpClient.SendAsync(request);
            var html = await response.Content.ReadAsStringAsync();

            // === КЛЮЧЕВАЯ ПРОВЕРКА: есть ли "Нет результатов" ===
            if (html.Contains("Нет результатов", StringComparison.OrdinalIgnoreCase))
            {
                Console.WriteLine($"  [!] По запросу '{component.Name}' ничего не найдено — пропускаем");
                return vulnerabilities; // Пустой список
            }

            // Логируем ответ для отладки
            Console.WriteLine($"  [DEBUG] Длина ответа: {html.Length} символов");
            Console.WriteLine($"  [DEBUG] Первые 500 символов ответа:\n{html.Substring(0, Math.Min(500, html.Length))}");
            Console.WriteLine($"  [DEBUG] Содержит 'nginx': {html.Contains("nginx", StringComparison.OrdinalIgnoreCase)}");
            Console.WriteLine($"  [DEBUG] Содержит 'ajax': {html.Contains("ajax")}");

            // Сохраняем ответ в файл для анализа
            File.WriteAllText($"debug_response_{component.Name.Replace(" ", "_")}.html", html);


            var doc = new HtmlDocument();
            doc.LoadHtml(html);

            // Ищем ссылки на уязвимости — они могут быть в формате /vul/2024-02851
            var links = doc.DocumentNode.SelectNodes("//a[contains(@href, '/vul/')]");

            if (links == null)
            {
                Console.WriteLine($"  [!] Не найдено результатов поиска для '{component.Name}'");
                return vulnerabilities;
            }

            var processedUrls = new HashSet<string>();

            foreach (var link in links)
            {
                var href = link.GetAttributeValue("href", "");
                if (string.IsNullOrEmpty(href)) continue;

                // Нормализуем ссылку
                if (!href.StartsWith("http"))
                {
                    href = "https://bdu.fstec.ru" + href;
                }

                // Извлекаем ID уязвимости (формат: BDU:2024-02851)
                var bduIdMatch = Regex.Match(href, @"/vul/(\d{4}-\d+)");
                if (!bduIdMatch.Success) continue;

                var bduId = "BDU:" + bduIdMatch.Groups[1].Value;

                if (processedUrls.Contains(href)) continue;
                processedUrls.Add(href);

                Console.WriteLine($"  Найдена уязвимость: {bduId}");

                // Загружаем страницу уязвимости
                try
                {
                    var vulnHtml = await _httpClient.GetStringAsync(href);
                    var vulnDoc = new HtmlDocument();
                    vulnDoc.LoadHtml(vulnHtml);

                    // Парсим таблицу "Уязвимое ПО" по уточненной структуре
                    var vulnInfos = ParseVulnerableSoftware(vulnDoc, component.Name, bduId, href);
                    vulnerabilities.AddRange(vulnInfos);

                    await Task.Delay(500); // Задержка между запросами
                }
                catch (Exception ex)
                {
                    Console.WriteLine($"  Ошибка загрузки {href}: {ex.Message}");
                }
            }

            return vulnerabilities;
        }

        private List<VulnerabilityInfo> ParseVulnerableSoftware(HtmlDocument doc, string searchName, string bduId, string url)
        {
            var results = new List<VulnerabilityInfo>();

            // Ищем основную таблицу атрибутов: table class="table table-striped attr-view-table"
            var attrTable = doc.DocumentNode.SelectSingleNode("//table[contains(@class, 'attr-view-table')]");
            if (attrTable == null)
            {
                Console.WriteLine($"  [!] Не найдена таблица attr-view-table на странице {url}");
                return results;
            }

            var attrRows = attrTable.SelectNodes(".//tr");
            if (attrRows == null) return results;

            // Ищем строку, в которой один из <td> содержит текст "Уязвимое ПО"
            foreach (var attrRow in attrRows)
            {
                var cells = attrRow.SelectNodes(".//td");
                if (cells == null || cells.Count < 2) continue;

                // Проверяем, есть ли в ячейках текст "Уязвимое ПО"
                bool isVulnSoftwareRow = false;
                foreach (var cell in cells)
                {
                    if (cell.InnerText.Trim().Contains("Уязвимое ПО"))
                    {
                        isVulnSoftwareRow = true;
                        break;
                    }
                }

                if (!isVulnSoftwareRow) continue;

                // Нашли нужную строку. Теперь ищем вложенную таблицу внутри этой строки
                // Структура: <tr><td>Уязвимое ПО</td><td>...<div>...<table class="table">...
                var innerTable = attrRow.SelectSingleNode(".//table[contains(@class, 'table')]");
                if (innerTable == null)
                {
                    // Возможно, таблица находится в соседней ячейке
                    foreach (var cell in cells)
                    {
                        innerTable = cell.SelectSingleNode(".//table[contains(@class, 'table')]");
                        if (innerTable != null) break;
                    }
                }

                if (innerTable == null)
                {
                    Console.WriteLine($"  [!] Не найдена вложенная таблица с ПО на странице {url}");
                    continue;
                }

                // Парсим вложенную таблицу
                var innerRows = innerTable.SelectNodes(".//tbody//tr");
                if (innerRows == null) continue;

                foreach (var innerRow in innerRows)
                {
                    var innerCells = innerRow.SelectNodes(".//td");
                    if (innerCells == null || innerCells.Count < 2) continue;

                    // По структуре: первый <td> - наименование, следующий <td> - версия
                    // Но нужно учесть, что перед наименованием может быть вендор
                    // Ищем ячейку с наименованием, которое совпадает с искомым (без учета регистра)
                    for (int i = 0; i < innerCells.Count - 1; i++)
                    {
                        string cellText = innerCells[i].InnerText.Trim();

                        // Проверяем, содержит ли ячейка искомое наименование (игнорируя регистр)
                        if (!string.IsNullOrEmpty(cellText) &&
                            cellText.IndexOf(searchName, StringComparison.OrdinalIgnoreCase) >= 0)
                        {
                            // Следующая ячейка — версия
                            string version = innerCells[i + 1].InnerText.Trim();

                            results.Add(new VulnerabilityInfo
                            {
                                BduId = bduId,
                                Url = url,
                                SoftwareName = cellText,
                                SoftwareVersion = version
                            });
                            break; // Нашли совпадение в этой строке, переходим к следующей
                        }
                    }
                }
            }

            return results;
        }

        private bool IsVersionInRange(string componentVersion, string fstecVersion)
        {
            if (string.IsNullOrEmpty(componentVersion) || string.IsNullOrEmpty(fstecVersion))
                return false;

            // Очищаем версию компонента от суффиксов типа "-M4", "-beta" и т.д.
            string cleanVersion = CleanVersion(componentVersion);

            // Парсим версию ФСТЭК
            return CheckVersionAgainstRange(cleanVersion, fstecVersion);
        }

        private string CleanVersion(string version)
        {
            if (string.IsNullOrEmpty(version)) return version;

            // Убираем суффиксы типа -M4, -beta, -alpha, -rc1 и т.д.
            var match = Regex.Match(version, @"^(\d+(?:\.\d+)*(?:\.\d+)*)");
            if (match.Success)
            {
                return match.Groups[1].Value;
            }

            return version;
        }

        private bool CheckVersionAgainstRange(string version, string range)
        {
            if (string.IsNullOrEmpty(range)) return false;

            range = range.Trim();

            // Формат: "от X до Y включительно"
            var rangeMatch = Regex.Match(range, @"от\s+([\d\.]+)\s+до\s+([\d\.]+)\s*(включительно)?");
            if (rangeMatch.Success)
            {
                string fromVersion = rangeMatch.Groups[1].Value;
                string toVersion = rangeMatch.Groups[2].Value;
                bool inclusive = rangeMatch.Groups[3].Success;

                var v = ParseVersion(version);
                var from = ParseVersion(fromVersion);
                var to = ParseVersion(toVersion);

                if (v == null || from == null || to == null) return false;

                int cmpFrom = CompareVersions(v, from);
                int cmpTo = CompareVersions(v, to);

                return cmpFrom >= 0 && (inclusive ? cmpTo <= 0 : cmpTo < 0);
            }

            // Формат: "до X"
            var toMatch = Regex.Match(range, @"до\s+([\d\.]+)");
            if (toMatch.Success)
            {
                string toVersion = toMatch.Groups[1].Value;
                var v = ParseVersion(version);
                var to = ParseVersion(toVersion);

                if (v == null || to == null) return false;

                return CompareVersions(v, to) < 0;
            }

            // Формат: "от X"
            var fromMatch = Regex.Match(range, @"от\s+([\d\.]+)");
            if (fromMatch.Success)
            {
                string fromVersion = fromMatch.Groups[1].Value;
                var v = ParseVersion(version);
                var from = ParseVersion(fromVersion);

                if (v == null || from == null) return false;

                return CompareVersions(v, from) >= 0;
            }

            // Формат: конкретная версия "X.Y.Z"
            var exactMatch = Regex.Match(range, @"^([\d\.]+)$");
            if (exactMatch.Success)
            {
                string exactVersion = exactMatch.Groups[1].Value;
                var v = ParseVersion(version);
                var exact = ParseVersion(exactVersion);

                if (v == null || exact == null) return false;

                return CompareVersions(v, exact) == 0;
            }

            return false;
        }

        private List<int> ParseVersion(string version)
        {
            if (string.IsNullOrEmpty(version)) return null;

            var parts = version.Split('.');
            var result = new List<int>();

            foreach (var part in parts)
            {
                if (int.TryParse(part, out int num))
                {
                    result.Add(num);
                }
            }

            return result.Count > 0 ? result : null;
        }

        private int CompareVersions(List<int> v1, List<int> v2)
        {
            int maxLength = Math.Max(v1.Count, v2.Count);

            for (int i = 0; i < maxLength; i++)
            {
                int part1 = i < v1.Count ? v1[i] : 0;
                int part2 = i < v2.Count ? v2[i] : 0;

                if (part1 < part2) return -1;
                if (part1 > part2) return 1;
            }

            return 0;
        }

        private void WriteResultsToExcel(List<ResultRow> results, string filePath)
        {
            using (var workbook = new XLWorkbook())
            {
                var worksheet = workbook.Worksheets.Add("Результаты");

                // Заголовки
                worksheet.Cell(1, 1).Value = "Наименование компонента";
                worksheet.Cell(1, 2).Value = "Версия компонента";
                worksheet.Cell(1, 3).Value = "Наименование ПО (ФСТЭК)";
                worksheet.Cell(1, 4).Value = "Версия ПО (ФСТЭК)";
                worksheet.Cell(1, 5).Value = "BDU ID";
                worksheet.Cell(1, 6).Value = "Ссылка";
                worksheet.Cell(1, 7).Value = "Статус";

                // Форматируем заголовки
                var headerRange = worksheet.Range(1, 1, 1, 7);
                headerRange.Style.Font.Bold = true;
                headerRange.Style.Fill.BackgroundColor = XLColor.LightGray;

                // Записываем данные
                int row = 2;
                foreach (var result in results)
                {
                    worksheet.Cell(row, 1).Value = result.ComponentName;
                    worksheet.Cell(row, 2).Value = result.ComponentVersion;
                    worksheet.Cell(row, 3).Value = result.FstecSoftwareName;
                    worksheet.Cell(row, 4).Value = result.FstecVersion;
                    worksheet.Cell(row, 5).Value = result.BduId;
                    worksheet.Cell(row, 6).Value = result.Url;
                    worksheet.Cell(row, 7).Value = result.Status;

                    var rowRange = worksheet.Range(row, 1, row, 7);

                    // Цветовая маркировка по статусу
                    if (result.Status == "Не найдено на сайте")
                    {
                        rowRange.Style.Fill.BackgroundColor = XLColor.LightGray; // Серый — не найдено
                    }
                    else if (result.IsMatch)
                    {
                        rowRange.Style.Fill.BackgroundColor = XLColor.LightGreen; // Зелёный — совпадение
                    }
                    else if (result.Status.StartsWith("Ошибка"))
                    {
                        rowRange.Style.Fill.BackgroundColor = XLColor.Orange; // Оранжевый — ошибка
                    }
                    else
                    {
                        rowRange.Style.Fill.BackgroundColor = XLColor.LightCoral; // Красный — версия не совпадает
                    }

                    row++;
                }

                // Автоподбор ширины колонок
                worksheet.Columns().AdjustToContents();

                workbook.SaveAs(filePath);
            }
        }
    }

    public class ResultRow
    {
        public string ComponentName { get; set; }
        public string ComponentVersion { get; set; }
        public string FstecSoftwareName { get; set; }
        public string FstecVersion { get; set; }
        public string BduId { get; set; }
        public string Url { get; set; }
        public bool IsMatch { get; set; }
        public string Status { get; set; }  // Новое поле
    }
}