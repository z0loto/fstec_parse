using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using ClosedXML.Excel;
using HtmlAgilityPack;
using OpenQA.Selenium;
using OpenQA.Selenium.Chrome;
using OpenQA.Selenium.Support.UI;

namespace FSTECParser
{
    public class Program
    {
        static async Task Main(string[] args)
        {
            Console.OutputEncoding = Encoding.UTF8;

            string inputFilePath = @"E:\fstak\input.xlsx";
            string outputFilePath = @"E:\fstak\output.xlsx";

            using (var parser = new FSTECParser())
            {
                await parser.ProcessAsync(inputFilePath, outputFilePath);
            }

            Console.WriteLine("Парсинг завершен. Результаты сохранены в " + outputFilePath);
        }
    }

    public class RawVulnerabilityLink
    {
        public string BduId { get; set; } = string.Empty;
        public string Url { get; set; } = string.Empty;
    }

    public class ComponentInfo
    {
        public string Name { get; set; } = string.Empty;
        public string Version { get; set; } = string.Empty;
    }

    public class VulnerabilityInfo
    {
        public string BduId { get; set; } = string.Empty;
        public string Url { get; set; } = string.Empty;
        public string SoftwareName { get; set; } = string.Empty;
        public string SoftwareVersion { get; set; } = string.Empty;
    }

    public class ResultRow
    {
        public string ComponentName { get; set; } = string.Empty;
        public string ComponentVersion { get; set; } = string.Empty;
        public string FstecSoftwareName { get; set; } = string.Empty;
        public string FstecVersion { get; set; } = string.Empty;
        public string BduId { get; set; } = string.Empty;
        public string Url { get; set; } = string.Empty;
        public bool IsMatch { get; set; }
        public string Status { get; set; } = string.Empty;
    }

    public class FSTECParser : IDisposable
    {
        private readonly IWebDriver _driver;
        private readonly HttpClient _httpClient;
        private const string UserAgent =
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36 Edg/150.0.0.0";

        public FSTECParser()
        {
            // Selenium WebDriver для страниц, требующих JavaScript
            var options = new ChromeOptions();

            // === ОБЯЗАТЕЛЬНЫЕ настройки для обхода SSL ===
            options.AddArgument("--ignore-certificate-errors");  // Игнорировать ошибки сертификатов
            options.AddArgument("--allow-running-insecure-content");  // Разрешить небезопасный контент
            options.AddArgument("--disable-web-security");  // Отключить проверку безопасности
            options.AddArgument("--ignore-urlfetcher-cert-requests");  // Игнорировать сертификаты URL
            options.AddArgument("--reduce-security-for-testing");      // Снизить безопасность для тестов

            options.AddArgument("--headless");
            options.AddArgument("--disable-gpu");
            options.AddArgument("--no-sandbox");
            options.AddArgument("--window-size=1920,1080");
            options.AddArgument($"user-agent={UserAgent}");

            // Флаг, чтобы сайт не определял автоматизацию
            options.AddExcludedArgument("enable-automation");
            options.AddAdditionalOption("useAutomationExtension", false);

            _driver = new ChromeDriver(options);
            _driver.Manage().Timeouts().ImplicitWait = TimeSpan.FromSeconds(5);

            // HttpClient для страницы результатов поиска (не требует JS)
            var handler = new HttpClientHandler
            {
                ServerCertificateCustomValidationCallback =
                    (HttpRequestMessage request, X509Certificate2? certificate,
                        X509Chain? chain, SslPolicyErrors sslErrors) => true
            };
            _httpClient = new HttpClient(handler);
            _httpClient.DefaultRequestHeaders.Add("User-Agent", UserAgent);
            _httpClient.DefaultRequestHeaders.Add("Accept",
                "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8");
            _httpClient.Timeout = TimeSpan.FromSeconds(180);
        }

        public void Dispose()
        {
            _driver?.Quit();
            _httpClient?.Dispose();
        }

        public async Task ProcessAsync(string inputFilePath, string outputFilePath)
        {
            // 1. Читаем компоненты из Excel
            var components = ReadComponentsFromExcel(inputFilePath);
            Console.WriteLine($"Загружено {components.Count} компонентов из файла");

            var results = new List<ResultRow>();
            int saveCounter = 0;  // Счетчик для пакетного сохранения

            // Создаем файл с заголовками, если его еще нет
            if (!File.Exists(outputFilePath))
            {
                CreateExcelWithHeaders(outputFilePath);
                Console.WriteLine($"[OK] Создан файл результатов: {outputFilePath}");
            }

            // 2. Для каждого компонента ищем на сайте ФСТЭК
            for (int i = 0; i < components.Count; i++)
            {
                var component = components[i];
                Console.WriteLine($"[{i + 1}/{components.Count}] Обработка: {component.Name} (версия: {component.Version})");

                try
                {
                    var vulnerabilities = await SearchVulnerabilitiesAsync(component);

                    if (vulnerabilities.Count == 0)
                    {
                        // Ничего не найдено — добавляем пустую запись
                        Console.WriteLine($"  [!] По запросу ничего не найдено — добавляем пустую запись");
                        results.Add(new ResultRow
                        {
                            ComponentName = component.Name,
                            ComponentVersion = component.Version,
                            FstecSoftwareName = "",
                            FstecVersion = "",
                            BduId = "",
                            Url = "",
                            IsMatch = false,
                            Status = "Не найдено на сайте"
                        });
                    }
                    else
                    {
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

                            if (IsVersionInRange(component.Version, vuln.SoftwareVersion))
                            {
                                result.IsMatch = true;
                                result.Status = "Совпадение версии";
                            }
                            else
                            {
                                if(result.FstecVersion == "")
                                {
                                    result.IsMatch = false;
                                    result.Status = "ПО не обнаружено в таблице";
                                }
                                result.IsMatch = false;
                                result.Status = "Версия не совпадает";
                            }

                            results.Add(result);
                        }
                    }

                    saveCounter++;

                    // === СОХРАНЕНИЕ КАЖДЫЕ 20 ЗАПИСЕЙ ===
                    if (results.Count >= 20)
                    {
                        Console.WriteLine($"  [SAVE] Сохраняю пакет из {results.Count} записей...");
                        AppendResultsToExcel(results, outputFilePath);
                        results.Clear();  // Очищаем список после сохранения
                        Console.WriteLine($"  [OK] Сохранено. Обработано компонентов: {saveCounter}");
                    }

                    // Задержка чтобы не перегружать сервер
                    await Task.Delay(1000);
                }
                catch (Exception ex)
                {
                    Console.WriteLine($"Ошибка при обработке {component.Name}: {ex.Message}");
                    results.Add(new ResultRow
                    {
                        ComponentName = component.Name,
                        ComponentVersion = component.Version,
                        FstecSoftwareName = "",
                        FstecVersion = "",
                        BduId = "",
                        Url = "",
                        IsMatch = false,
                        Status = $"Ошибка: {ex.Message}"
                    });
                    saveCounter++;
                }
            }

            // === СОХРАНЕНИЕ ОСТАВШИХСЯ ЗАПИСЕЙ (если их меньше 20) ===
            if (results.Count > 0)
            {
                Console.WriteLine($"[SAVE] Сохраняю оставшиеся {results.Count} записей...");
                AppendResultsToExcel(results, outputFilePath);
                Console.WriteLine($"[OK] Все результаты сохранены");
            }
            else
            {
                Console.WriteLine($"[OK] Все результаты уже сохранены");
            }
        }

        private void CreateExcelWithHeaders(string filePath)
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

                // Автоподбор ширины колонок
                worksheet.Columns().AdjustToContents();

                workbook.SaveAs(filePath);
            }
        }

        private void AppendResultsToExcel(List<ResultRow> results, string filePath)
        {
            if (results.Count == 0) return;

            try
            {
                using (var workbook = new XLWorkbook(filePath))
                {
                    var worksheet = workbook.Worksheet("Результаты");

                    // Находим первую пустую строку
                    int startRow = worksheet.LastRowUsed()?.RowNumber() + 1 ?? 2;

                    // Записываем данные
                    int row = startRow;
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
                            rowRange.Style.Fill.BackgroundColor = XLColor.LightGray;
                        }
                        else if (result.IsMatch)
                        {
                            rowRange.Style.Fill.BackgroundColor = XLColor.LightGreen;
                        }
                        else if (result.Status.StartsWith("Ошибка"))
                        {
                            rowRange.Style.Fill.BackgroundColor = XLColor.Orange;
                        }
                        else
                        {
                            rowRange.Style.Fill.BackgroundColor = XLColor.LightCoral;
                        }

                        row++;
                    }

                    // Автоподбор ширины колонок
                    worksheet.Columns().AdjustToContents();

                    workbook.Save();
                }
            }
            catch (Exception ex)
            {
                Console.WriteLine($"[ERROR] Ошибка при сохранении в Excel: {ex.Message}");
                Console.WriteLine($"[ERROR] Возможно, файл открыт в Excel. Закройте его и повторите.");
            }
        }


        private List<ComponentInfo> ReadComponentsFromExcel(string filePath)
        {
            var components = new List<ComponentInfo>();

            using (var workbook = new XLWorkbook(filePath))
            {
                var worksheet = workbook.Worksheet(1);
                var rows = worksheet.RowsUsed();

                foreach (var row in rows)
                {
                    var name = row.Cell(1).GetValue<string>();
                    var version = row.Cell(2).GetValue<string>();

                    if (!string.IsNullOrWhiteSpace(name))
                    {
                        // Заменяем "-" на " " в наименовании
                        name = name.Replace("-", " ").Trim();
                        version = version?.Replace(",", ".").Trim() ?? "";

                        components.Add(new ComponentInfo
                        {
                            Name = name,
                            Version = version
                        });
                    }
                }
            }

            return components;
        }

        // Поиск уязвимостей для одного компонента на сайте ФСТЭК
        private async Task<List<VulnerabilityInfo>> SearchVulnerabilitiesAsync(ComponentInfo component)
        {
            var vulnerabilities = new List<VulnerabilityInfo>();

            string searchUrl = $"https://bdu.fstec.ru/vul?ajax=vuls&search={Uri.EscapeDataString(component.Name)}";

            var request = new HttpRequestMessage(HttpMethod.Get, searchUrl);
            request.Headers.Add("X-Requested-With", "XMLHttpRequest");

            var response = await _httpClient.SendAsync(request);
            var html = await response.Content.ReadAsStringAsync();

            // Проверка: поиск ничего не нашёл
            if (html.Contains("Нет результатов", StringComparison.OrdinalIgnoreCase))
            {
                Console.WriteLine($"  [!] По запросу '{component.Name}' ничего не найдено — пропускаем");
                return vulnerabilities;
            }

            var doc = new HtmlDocument();
            doc.LoadHtml(html);

            // Ищем ссылки на уязвимости
            var links = doc.DocumentNode.SelectNodes(
                "//a[contains(@href, '/vul/') " +
                "and not(contains(@href, '?')) " +
                "and not(ancestor::nav) " +
                "and not(ancestor::header) " +
                "and not(ancestor::footer)]"
            );

            if (links == null) return vulnerabilities;

            var bduIdPattern = new Regex(@"/vul/(\d{4}-\d+)\s*$");
            var processedUrls = new HashSet<string>();

            foreach (var link in links)
            {
                var href = link.GetAttributeValue("href", "");
                if (string.IsNullOrEmpty(href)) continue;

                var match = bduIdPattern.Match(href);
                if (!match.Success) continue;

                var bduId = "BDU:" + match.Groups[1].Value;
                var fullUrl = href.StartsWith("http") ? href : "https://bdu.fstec.ru" + href;

                if (processedUrls.Contains(fullUrl)) continue;
                processedUrls.Add(fullUrl);

                Console.WriteLine($"  Найдена уязвимость: {bduId}");

                try
                {
                    // Передаём _driver, т.к. страница уязвимости требует JavaScript
                    var vulnInfos = ParseVulnerableSoftware(_driver, component.Name, bduId, fullUrl);
                    vulnerabilities.AddRange(vulnInfos);

                    await Task.Delay(500);
                }
                catch (Exception ex)
                {
                    Console.WriteLine($"  Ошибка загрузки {fullUrl}: {ex.Message}");
                }
            }

            return vulnerabilities;
        }

        private List<VulnerabilityInfo> ParseVulnerableSoftware(
            IWebDriver driver, string searchName, string bduId, string url)
        {
            var results = new List<VulnerabilityInfo>();

            Console.WriteLine($"  [DEBUG] Загружаю страницу уязвимости: {url}");

            // Открываем страницу в реальном браузере
            driver.Navigate().GoToUrl(url);

            // Ждём, пока Vue.js отрендерит данные (исчезнут шаблоны {{...}})
            var wait = new WebDriverWait(driver, TimeSpan.FromSeconds(175));
            try
            {
                wait.Until(d =>
                {
                    var body = d.FindElement(By.TagName("body"));
                    var text = body.Text;
                    // Если нет шаблонов Vue — значит страница отрендерена
                    return !text.Contains("{{") && text.Contains("Уязвимое ПО");
                });
                Console.WriteLine($"  [OK] Страница отрендерена");
            }
            catch (WebDriverTimeoutException)
            {
                Console.WriteLine($"  [!] Таймаут ожидания рендеринга страницы");
                return results;
            }

            // Получаем отрендерённый HTML
            var renderedHtml = driver.PageSource;
            var doc = new HtmlDocument();
            doc.LoadHtml(renderedHtml);

            // === ШАГ 1: Находим основную таблицу атрибутов ===
            var attrTable = doc.DocumentNode.SelectSingleNode(
                "//table[contains(@class, 'attr-view-table')]"
            );

            if (attrTable == null)
            {
                Console.WriteLine($"  [!] Таблица 'attr-view-table' не найдена");
                return results;
            }

            // === ШАГ 2: Находим строку с "Уязвимое ПО" ===
            var vulnRow = attrTable.SelectSingleNode(".//tr[td[contains(., 'Уязвимое ПО')]]");

            if (vulnRow == null)
            {
                Console.WriteLine($"  [!] Строка 'Уязвимое ПО' не найдена");
                return results;
            }

            // === ШАГ 3: Находим вложенную таблицу с ПО ===
            var softwareTable = vulnRow.SelectSingleNode(".//table[contains(@class, 'table')]");

            if (softwareTable == null)
            {
                Console.WriteLine($"  [!] Вложенная таблица с ПО не найдена");
                return results;
            }

            // === ШАГ 4: Находим строки (с tbody или без) ===
            var innerRows = softwareTable.SelectNodes(".//tbody//tr")
                            ?? softwareTable.SelectNodes(".//tr");

            if (innerRows == null || innerRows.Count == 0)
            {
                Console.WriteLine($"  [!] Строки в таблице не найдены");
                return results;
            }

            Console.WriteLine($"  [OK] Найдено {innerRows.Count - 1} строк с ПО");

            // === ШАГ 5: Обрабатываем каждую строку ===
            foreach (var row in innerRows)
            {
                var cells = row.SelectNodes(".//td");
                if (cells == null || cells.Count < 3) continue;

                // Ячейка 0: Вендор
                // Ячейка 1: Наименование ПО
                // Ячейка 2: Версия ПО
                string vendor = cells[0].InnerText.Trim();
                string softwareName = cells[1].InnerText.Trim();
                string version = cells[2].InnerText.Trim();

                Console.WriteLine($"  [DEBUG] Строка: '{vendor}' | '{softwareName}' | '{version}'");

                // Проверяем, совпадает ли наименование с искомым (игнорируя регистр)
                if (!string.IsNullOrEmpty(softwareName) &&
                    softwareName.IndexOf(searchName, StringComparison.OrdinalIgnoreCase) >= 0)
                {
                    Console.WriteLine($"  [OK] Найдено совпадение: '{softwareName}' (версия: '{version}')");

                    results.Add(new VulnerabilityInfo
                    {
                        BduId = bduId,
                        Url = url,
                        SoftwareName = softwareName,
                        SoftwareVersion = version
                    });
                }
            }

            if (results.Count == 0)
            {
                Console.WriteLine($"  [!] В таблице не найдено ПО с именем '{searchName}'");
                results.Add(new VulnerabilityInfo
                {
                    BduId = bduId,
                    Url = url,
                    SoftwareName = "",
                    SoftwareVersion = ""
                });
            }

            return results;
        }

        private void IsCountEmphty() { }
        private bool IsVersionInRange(string componentVersion, string fstecVersion)
        {
            if (string.IsNullOrEmpty(componentVersion) || string.IsNullOrEmpty(fstecVersion))
                return false;

            // Очищаем версию компонента от суффиксов типа "-M4", "-beta" и т.д.
            string cleanVersion = CleanVersion(componentVersion);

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

        private List<int>? ParseVersion(string version)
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

        //private void WriteResultsToExcel(List<ResultRow> results, string filePath)
        //{
        //    using (var workbook = new XLWorkbook())
        //    {
        //        var worksheet = workbook.Worksheets.Add("Результаты");

        //        // Заголовки
        //        worksheet.Cell(1, 1).Value = "Наименование компонента";
        //        worksheet.Cell(1, 2).Value = "Версия компонента";
        //        worksheet.Cell(1, 3).Value = "Наименование ПО (ФСТЭК)";
        //        worksheet.Cell(1, 4).Value = "Версия ПО (ФСТЭК)";
        //        worksheet.Cell(1, 5).Value = "BDU ID";
        //        worksheet.Cell(1, 6).Value = "Ссылка";
        //        worksheet.Cell(1, 7).Value = "Статус";

        //        // Форматируем заголовки
        //        var headerRange = worksheet.Range(1, 1, 1, 7);
        //        headerRange.Style.Font.Bold = true;
        //        headerRange.Style.Fill.BackgroundColor = XLColor.LightGray;

        //        // Записываем данные
        //        int row = 2;
        //        foreach (var result in results)
        //        {
        //            worksheet.Cell(row, 1).Value = result.ComponentName;
        //            worksheet.Cell(row, 2).Value = result.ComponentVersion;
        //            worksheet.Cell(row, 3).Value = result.FstecSoftwareName;
        //            worksheet.Cell(row, 4).Value = result.FstecVersion;
        //            worksheet.Cell(row, 5).Value = result.BduId;
        //            worksheet.Cell(row, 6).Value = result.Url;
        //            worksheet.Cell(row, 7).Value = result.Status;

        //            var rowRange = worksheet.Range(row, 1, row, 7);

        //            // Цветовая маркировка по статусу
        //            if (result.Status == "Не найдено на сайте")
        //            {
        //                rowRange.Style.Fill.BackgroundColor = XLColor.LightGray;
        //            }
        //            else if (result.IsMatch)
        //            {
        //                rowRange.Style.Fill.BackgroundColor = XLColor.LightGreen;
        //            }
        //            else if (result.Status.StartsWith("Ошибка"))
        //            {
        //                rowRange.Style.Fill.BackgroundColor = XLColor.Orange;
        //            }
        //            else
        //            {
        //                rowRange.Style.Fill.BackgroundColor = XLColor.LightCoral;
        //            }

        //            row++;
        //        }

        //        // Автоподбор ширины колонок
        //        worksheet.Columns().AdjustToContents();

        //        workbook.SaveAs(filePath);
        //    }
        //}
    }
}