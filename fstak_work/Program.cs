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

    public enum ParseResultType
    {
        Success,           // Найдено совпадение
        NotFoundInTable,   // Таблица есть, но ПО не найдено
        TableNotFound,     // Таблица не найдена (ошибка рендеринга)
        Error              // Другая ошибка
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
        public string RenderError { get; set; } = string.Empty;

        // Новое поле: тип результата парсинга
        public ParseResultType ResultType { get; set; } = ParseResultType.Success;

        public string OtherIds { get; set; } = string.Empty;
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

        public string OtherIds { get; set; } = string.Empty;
    }

    public class FSTECParser : IDisposable
    {
        private IWebDriver _driver;
        private readonly HttpClient _httpClient;
        private const string UserAgent =
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36 Edg/150.0.0.0";
        private int _vulnCount = 0;
        private const int RestartAfterVulns = 50; // Перезапускать каждые 50 уязвимостей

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
            options.AddArgument("--disable-dev-shm-usage"); // Заставляет Chrome использовать для временных файлов диск, а не оперативную память.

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
            _httpClient.Timeout = TimeSpan.FromSeconds(300);
        }

        public void Dispose()
        {
            _driver?.Quit();
            _httpClient?.Dispose();
        }

        public async Task ProcessAsync(string inputFilePath, string outputFilePath)
        {
            var components = ReadComponentsFromExcel(inputFilePath);
            Console.WriteLine($"Загружено {components.Count} компонентов из файла");

            var results = new List<ResultRow>();
            int saveCounter = 0;

            if (!File.Exists(outputFilePath))
            {
                CreateExcelWithHeaders(outputFilePath);
            }

            for (int i = 0; i < components.Count; i++)
            {
                var component = components[i];
                Console.WriteLine($"[{i + 1}/{components.Count}] Обработка: {component.Name} (версия: {component.Version})");

                try
                {
                    // Шаг 1: Ищем все ссылки (синхронно, т.к. HttpClient не любит async в цикле)
                    List<RawVulnerabilityLink> rawLinks;
                    try
                    {
                        rawLinks = FindVulnerabilityLinks(component);
                    }
                    catch (Exception ex)
                    {
                        Console.WriteLine($"  [!] Ошибка поиска: {ex.Message}");
                        results.Add(new ResultRow
                        {
                            ComponentName = component.Name,
                            ComponentVersion = component.Version,
                            Status = $"Ошибка поиска: {ex.Message}"
                        });
                        saveCounter++;
                        continue;
                    }

                    // Шаг 2: Если ссылок нет — истинное "не найдено"
                    if (rawLinks.Count == 0)
                    {
                        results.Add(new ResultRow
                        {
                            ComponentName = component.Name,
                            ComponentVersion = component.Version,
                            Status = "Не найдено на сайте"
                        });
                        saveCounter++;
                    }
                    else
                    {
                        // Шаг 3: Для каждой ссылки пытаемся отрендерить
                        foreach (var link in rawLinks)
                        {
                            var vulnInfo = RenderVulnerabilityPage(_driver, component.Name, link);

                            var result = new ResultRow
                            {
                                ComponentName = component.Name,
                                ComponentVersion = component.Version,
                                BduId = vulnInfo.BduId,
                                OtherIds = vulnInfo.OtherIds,
                                Url = vulnInfo.Url,
                                FstecSoftwareName = vulnInfo.SoftwareName,
                                FstecVersion = vulnInfo.SoftwareVersion
                            };

                            // Определяем статус на основе типа результата
                            switch (vulnInfo.ResultType)
                            {
                                case ParseResultType.Success:
                                    if (IsVersionInRange(component.Version, vulnInfo.SoftwareVersion))
                                    {
                                        result.IsMatch = true;
                                        result.Status = "Совпадение версии";
                                    }
                                    else
                                    {
                                        result.IsMatch = false;
                                        result.Status = "Версия не совпадает";
                                    }
                                    break;

                                case ParseResultType.NotFoundInTable:
                                    result.IsMatch = false;
                                    result.Status = vulnInfo.RenderError;
                                    // Будет: "ПО '...' не обнаружено в таблице Уязвимое ПО"
                                    break;

                                case ParseResultType.TableNotFound:
                                    result.IsMatch = false;
                                    result.Status = vulnInfo.RenderError;
                                    // Будет: "Таблица attr-view-table не найдена" и т.д.
                                    break;

                                case ParseResultType.Error:
                                default:
                                    result.IsMatch = false;
                                    result.Status = vulnInfo.RenderError;
                                    break;
                            }

                            results.Add(result);
                        }
                        saveCounter++;
                    }

                    // Сохранение каждые 10 записей
                    if (results.Count >= 10)
                    {
                        Console.WriteLine($"  [SAVE] Сохраняю пакет из {results.Count} записей...");
                        AppendResultsToExcel(results, outputFilePath);
                        results.Clear();
                    }

                    await Task.Delay(1000);
                }
                catch (Exception ex)
                {
                    Console.WriteLine($"Ошибка при обработке {component.Name}: {ex.Message}");
                    results.Add(new ResultRow
                    {
                        ComponentName = component.Name,
                        ComponentVersion = component.Version,
                        Status = $"Ошибка: {ex.Message}"
                    });
                    saveCounter++;
                }
            }

            // Сохранение остатка
            if (results.Count > 0)
            {
                Console.WriteLine($"[SAVE] Сохраняю оставшиеся {results.Count} записей...");
                AppendResultsToExcel(results, outputFilePath);
            }
            // === НОВОЕ: формируем отчёт (только совпадения и ошибки) ===
            // Собираем все результаты из файла, чтобы отчёт был полным
            // (т.к. results сейчас может быть пустым после последнего сохранения)
            string reportFilePath = Path.Combine(
                Path.GetDirectoryName(outputFilePath) ?? "",
                Path.GetFileNameWithoutExtension(outputFilePath) + "_report.xlsx"
            );

            WriteFilteredReportFromExcel(outputFilePath, reportFilePath);

            Console.WriteLine("\n=== ИТОГИ ===");
            Console.WriteLine($"Полный файл (отладка): {outputFilePath}");
            Console.WriteLine($"Отчёт (совпадения + ошибки): {reportFilePath}");

        }

        /// <summary>
        /// Читает все результаты из основного Excel и формирует отчёт
        /// </summary>
        private void WriteFilteredReportFromExcel(string sourceFilePath, string reportFilePath)
        {
            if (!File.Exists(sourceFilePath))
            {
                Console.WriteLine($"[REPORT] Исходный файл не найден: {sourceFilePath}");
                return;
            }

            var allResults = new List<ResultRow>();

            using (var workbook = new XLWorkbook(sourceFilePath))
            {
                var worksheet = workbook.Worksheet("Результаты");
                var rows = worksheet.RowsUsed();
                bool isFirst = true;

                foreach (var row in rows)
                {
                    if (isFirst) { isFirst = false; continue; } // пропускаем шапку

                    var r = new ResultRow
                    {
                        ComponentName = row.Cell(1).GetValue<string>() ?? "",
                        ComponentVersion = row.Cell(2).GetValue<string>() ?? "",
                        FstecSoftwareName = row.Cell(3).GetValue<string>() ?? "",
                        FstecVersion = row.Cell(4).GetValue<string>() ?? "",
                        BduId = row.Cell(5).GetValue<string>() ?? "",
                        OtherIds = row.Cell(6).GetValue<string>() ?? "", 
                        Url = row.Cell(7).GetValue<string>() ?? "",  
                        Status = row.Cell(8).GetValue<string>() ?? "",  
                        IsMatch = (row.Cell(8).Style.Fill.BackgroundColor == XLColor.LightGreen)
                    };

                    allResults.Add(r);
                }
            }

            WriteFilteredReportToExcel(allResults, reportFilePath);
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
                worksheet.Cell(1, 6).Value = "Идентификаторы других систем описаний уязвимостей"; // <--- НОВЫЙ СТОЛБЕЦ
                worksheet.Cell(1, 7).Value = "Ссылка";
                worksheet.Cell(1, 8).Value = "Статус";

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
                        worksheet.Cell(row, 6).Value = result.OtherIds;
                        worksheet.Cell(row, 7).Value = result.Url;    
                        worksheet.Cell(row, 8).Value = result.Status;

                        // Включаем перенос текста для ячейки с идентификаторами, чтобы \n работал
                        worksheet.Cell(row, 6).Style.Alignment.WrapText = true;

                        var rowRange = worksheet.Range(row, 1, row, 8); // Обновлен диапазон до 8 столбцов

                        // Цветовая маркировка по статусу
                        if (result.Status == "Не найдено на сайте")
                        {
                            rowRange.Style.Fill.BackgroundColor = XLColor.LightGray;
                        }
                        else if (result.Status.Contains("не обнаружено в таблице", StringComparison.OrdinalIgnoreCase))
                        {
                            rowRange.Style.Fill.BackgroundColor = XLColor.Yellow; // Жёлтый — таблица есть, но ПО нет
                        }
                        else if (result.IsMatch)
                        {
                            rowRange.Style.Fill.BackgroundColor = XLColor.LightGreen;
                        }
                        else if (result.Status.StartsWith("Ошибка") ||
                                 result.Status.StartsWith("Таймаут") ||
                                 result.Status.Contains("не найдена"))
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

        private List<RawVulnerabilityLink> FindVulnerabilityLinks(ComponentInfo component)
        {
            var allLinks = new List<RawVulnerabilityLink>();
            var processedUrls = new HashSet<string>();
            var bduIdPattern = new Regex(@"/vul/(\d{4}-\d+)\s*$");

            // === НОВОЕ: Определяем, нужно ли добавить пробел ===
            string searchQuery = component.Name;

            // Если в наименовании нет пробелов и нет дефисов — это одно короткое слово
            // Добавляем пробел в конец для точного поиска
            if (!searchQuery.Contains(" ") && !searchQuery.Contains("-"))
            {
                searchQuery = " " + searchQuery;
                Console.WriteLine($"  [DEBUG] Добавлен пробел для точного поиска: '{searchQuery.Trim()}'");
            }

            string searchUrl = $"https://bdu.fstec.ru/vul?ajax=vuls&search={Uri.EscapeDataString(searchQuery)}&size=100";

            Console.WriteLine($"  [DEBUG] Начинаю поиск уязвимостей для '{component.Name}'");
            Console.WriteLine($"  [DEBUG] URL поиска: {searchUrl}");

            int currentPage = 1;
            int maxPages = 50;

            while (currentPage <= maxPages)
            {
                Console.WriteLine($"  [DEBUG] Парсинг страницы {currentPage}: {searchUrl}");

                var request = new HttpRequestMessage(HttpMethod.Get, searchUrl);
                request.Headers.Add("X-Requested-With", "XMLHttpRequest");

                var response = _httpClient.SendAsync(request).GetAwaiter().GetResult();
                var html = response.Content.ReadAsStringAsync().GetAwaiter().GetResult();

                if (html.Contains("Нет результатов", StringComparison.OrdinalIgnoreCase))
                {
                    if (currentPage == 1)
                    {
                        Console.WriteLine($"  [!] По запросу '{component.Name}' ничего не найдено");
                    }
                    return allLinks;
                }

                var doc = new HtmlDocument();
                doc.LoadHtml(html);

                // Ищем ссылки на уязвимости на текущей странице
                var linkNodes = doc.DocumentNode.SelectNodes(
                    "//a[contains(@href, '/vul/') " +
                    "and not(contains(@href, '?')) " +
                    "and not(ancestor::nav) " +
                    "and not(ancestor::header) " +
                    "and not(ancestor::footer) " +
                    "and not(ancestor::ul[contains(@class, 'pagination')])]"
                );

                int linksFoundOnPage = 0;
                if (linkNodes != null)
                {
                    foreach (var linkNode in linkNodes)
                    {
                        var href = linkNode.GetAttributeValue("href", "");
                        if (string.IsNullOrEmpty(href)) continue;

                        var match = bduIdPattern.Match(href);
                        if (!match.Success) continue;

                        var bduId = "BDU:" + match.Groups[1].Value;
                        var fullUrl = href.StartsWith("http") ? href : "https://bdu.fstec.ru" + href;

                        if (processedUrls.Contains(fullUrl)) continue;
                        processedUrls.Add(fullUrl);

                        allLinks.Add(new RawVulnerabilityLink { BduId = bduId, Url = fullUrl });
                        linksFoundOnPage++;
                    }
                }

                Console.WriteLine($"  [DEBUG] Найдено {linksFoundOnPage} уязвимостей на странице {currentPage}");

                // Ищем ссылку на следующую страницу
                var nextPageLink = FindNextPageLink(doc, searchUrl);

                if (nextPageLink == null)
                {
                    Console.WriteLine($"  [DEBUG] Достигнута последняя страница — завершаю пагинацию");
                    break;
                }

                searchUrl = nextPageLink;
                currentPage++;

                System.Threading.Thread.Sleep(1000);
            }

            if (currentPage > maxPages)
            {
                Console.WriteLine($"  [!] Достигнут лимит в {maxPages} страниц");
            }

            Console.WriteLine($"  [OK] Всего найдено {allLinks.Count} уязвимостей на {currentPage} страницах");
            return allLinks;
        }

        /// <summary>
        /// Записывает в Excel только совпадения (IsMatch=true) и ошибки.
        /// Исключает: "Не найдено на сайте" и "Версия не совпадает".
        /// </summary>
        private void WriteFilteredReportToExcel(List<ResultRow> allResults, string filePath)
        {
            // Фильтруем: оставляем только важное
            var filtered = allResults.Where(r =>
                r.IsMatch ||                                      // Совпадение версии
                r.Status.StartsWith("Ошибка", StringComparison.OrdinalIgnoreCase) ||
                r.Status.StartsWith("Таймаут", StringComparison.OrdinalIgnoreCase) ||
                r.Status.Contains("не найдена", StringComparison.OrdinalIgnoreCase) ||
                r.Status.Contains("критическая", StringComparison.OrdinalIgnoreCase) ||
                r.Status.Contains("пустой результат", StringComparison.OrdinalIgnoreCase)
            ).ToList();

            Console.WriteLine($"\n[REPORT] Формирую отчёт: {filtered.Count} записей из {allResults.Count}");
            Console.WriteLine($"  - Совпадений (IsMatch=true): {allResults.Count(r => r.IsMatch)}");
            Console.WriteLine($"  - Ошибок/проблем: {filtered.Count(r => !r.IsMatch)}");

            if (filtered.Count == 0)
            {
                Console.WriteLine($"[REPORT] Нет записей для отчёта — файл не создаётся");
                return;
            }

            using (var workbook = new XLWorkbook())
            {
                var worksheet = workbook.Worksheets.Add("Отчёт");

                // Заголовки
                worksheet.Cell(1, 1).Value = "Наименование компонента";
                worksheet.Cell(1, 2).Value = "Версия компонента";
                worksheet.Cell(1, 3).Value = "Наименование ПО (ФСТЭК)";
                worksheet.Cell(1, 4).Value = "Версия ПО (ФСТЭК)";
                worksheet.Cell(1, 5).Value = "BDU ID";
                worksheet.Cell(1, 6).Value = "Идентификаторы других систем описаний уязвимостей";
                worksheet.Cell(1, 7).Value = "Ссылка";
                worksheet.Cell(1, 8).Value = "Статус";

                var headerRange = worksheet.Range(1, 1, 1, 7);
                headerRange.Style.Font.Bold = true;
                headerRange.Style.Fill.BackgroundColor = XLColor.LightGray;
                headerRange.Style.Alignment.Horizontal = XLAlignmentHorizontalValues.Center;

                int row = 2;
                foreach (var result in filtered)
                {
                    worksheet.Cell(row, 1).Value = result.ComponentName;
                    worksheet.Cell(row, 2).Value = result.ComponentVersion;
                    worksheet.Cell(row, 3).Value = result.FstecSoftwareName;
                    worksheet.Cell(row, 4).Value = result.FstecVersion;
                    worksheet.Cell(row, 5).Value = result.BduId;
                    worksheet.Cell(row, 6).Value = result.OtherIds;
                    worksheet.Cell(row, 6).Style.Alignment.WrapText = true;
                    worksheet.Cell(row, 7).Value = result.Url;
                    worksheet.Cell(row, 8).Value = result.Status;

                    var rowRange = worksheet.Range(row, 1, row, 8);

                    // Цветовая маркировка
                    if (result.IsMatch)
                    {
                        rowRange.Style.Fill.BackgroundColor = XLColor.LightGreen;
                    }
                    else if (result.Status.StartsWith("Ошибка", StringComparison.OrdinalIgnoreCase) ||
                             result.Status.StartsWith("Таймаут", StringComparison.OrdinalIgnoreCase))
                    {
                        rowRange.Style.Fill.BackgroundColor = XLColor.Orange;
                    }
                    else
                    {
                        rowRange.Style.Fill.BackgroundColor = XLColor.LightYellow;
                    }

                    row++;
                }

                // Автоподбор ширины
                worksheet.Columns().AdjustToContents();

                // Заморозить шапку для удобства
                worksheet.SheetView.FreezeRows(1);

                workbook.SaveAs(filePath);
            }

            Console.WriteLine($"[REPORT] Отчёт сохранён: {filePath}");
        }


        /// <summary>
        /// Ищет ссылку на следующую страницу пагинации
        /// </summary>
        /// <summary>
        /// Ищет ссылку на следующую страницу пагинации
        /// </summary>
        private string FindNextPageLink(HtmlDocument doc, string currentUrl)
        {
            // Ищем блок пагинации
            var pagination = doc.DocumentNode.SelectSingleNode("//ul[contains(@class, 'pagination')]");
            if (pagination == null)
            {
                Console.WriteLine($"  [DEBUG] Блок пагинации не найден");
                return null;
            }

            // Ищем <li class="next"> БЕЗ класса "disabled"
            // Если next имеет класс "disabled" — это последняя страница
            var nextLi = pagination.SelectSingleNode(".//li[contains(@class, 'next') and not(contains(@class, 'disabled'))]");

            if (nextLi == null)
            {
                Console.WriteLine($"  [DEBUG] Кнопка 'next' не найдена или disabled — это последняя страница");
                return null;
            }

            // Берём ссылку из <li class="next">
            var nextLink = nextLi.SelectSingleNode(".//a");
            if (nextLink == null)
            {
                Console.WriteLine($"  [DEBUG] Внутри <li class='next'> нет ссылки <a>");
                return null;
            }

            var href = nextLink.GetAttributeValue("href", "");
            if (string.IsNullOrEmpty(href))
            {
                Console.WriteLine($"  [DEBUG] Ссылка next пустая");
                return null;
            }

            // Декодируем HTML-сущности (&amp; -> &)
            href = System.Net.WebUtility.HtmlDecode(href);

            // Преобразуем относительную ссылку в абсолютную
            var fullUrl = href.StartsWith("http") ? href : "https://bdu.fstec.ru" + href;

            Console.WriteLine($"  [DEBUG] Найдена следующая страница: {fullUrl}");
            return fullUrl;
        }


        private VulnerabilityInfo RenderVulnerabilityPage(
     IWebDriver driver, string searchName, RawVulnerabilityLink link)
        {
            try
            {
                var results = ParseVulnerableSoftware(driver, searchName, link.BduId, link.Url);

                // ParseVulnerableSoftware уже вернул правильный результат
                // (успешное совпадение, "не найдено в таблице" или ошибку)
                if (results.Count > 0)
                {
                    return results[0];
                }

                // На всякий случай (если вернулся пустой список)
                return new VulnerabilityInfo
                {
                    BduId = link.BduId,
                    Url = link.Url,
                    ResultType = ParseResultType.Error,
                    RenderError = "Неизвестная ошибка: пустой результат"
                };
            }
            catch (Exception ex)
            {
                Console.WriteLine($"  [!] КРИТИЧЕСКАЯ ОШИБКА: {link.BduId} — {ex.Message}");
                return new VulnerabilityInfo
                {
                    BduId = link.BduId,
                    Url = link.Url,
                    ResultType = ParseResultType.Error,
                    RenderError = $"Критическая ошибка: {ex.Message}"
                };
            }
        }

        private List<VulnerabilityInfo> ParseVulnerableSoftware(
    IWebDriver driver, string searchName, string bduId, string url)
        {
            //RestartDriverIfNeeded();
            var results = new List<VulnerabilityInfo>();

            Console.WriteLine($"  [DEBUG] Загружаю страницу уязвимости: {url}");

            try
            {
                driver.Navigate().GoToUrl(url);
                System.Threading.Thread.Sleep(2000);

                // Ждём появления таблицы атрибутов
                var wait = new WebDriverWait(driver, TimeSpan.FromSeconds(180));
                wait.Until(d =>
                {
                    var tables = d.FindElements(By.CssSelector("table.attr-view-table"));
                    return tables.Count > 0;
                });

                System.Threading.Thread.Sleep(3000);

                var renderedHtml = driver.PageSource;
                var doc = new HtmlDocument();
                doc.LoadHtml(renderedHtml);

                // === ИЗВЛЕЧЕНИЕ ИДЕНТИФИКАТОРОВ (CVE, GHSA) ===
                var otherIdsList = new List<string>();
                var idNodes = doc.DocumentNode.SelectNodes("//li[contains(., 'CVE:') or contains(., 'GHSA:')]");

                if (idNodes != null)
                {
                    foreach (var node in idNodes)
                    {
                        // Текст внутри <li> выглядит как "CVE: CVE-2025-31160"
                        var text = node.InnerText.Trim();
                        var parts = text.Split(':');
                        if (parts.Length >= 2)
                        {
                            var id = parts[1].Trim(); // Берем всё после двоеточия и убираем пробелы
                            if (!string.IsNullOrEmpty(id))
                            {
                                otherIdsList.Add(id);
                            }
                        }
                    }
                }

                // Объединяем найденные идентификаторы через перенос строки
                string otherIdsString = string.Join("\n", otherIdsList);



                // ШАГ 1: Находим основную таблицу
                var attrTable = doc.DocumentNode.SelectSingleNode(
                    "//table[contains(@class, 'attr-view-table')]"
                );

                if (attrTable == null)
                {
                    Console.WriteLine($"  [!] Таблица 'attr-view-table' не найдена");
                    // Таблица не найдена — это ошибка рендеринга
                    return new List<VulnerabilityInfo>
            {
                new VulnerabilityInfo
                {
                    BduId = bduId,
                    Url = url,
                    ResultType = ParseResultType.TableNotFound,
                    RenderError = "Таблица attr-view-table не найдена"
                }
            };
                }

                // ШАГ 2: Находим строку с "Уязвимое ПО"
                var vulnRow = attrTable.SelectSingleNode(".//tr[td[contains(., 'Уязвимое ПО')]]");

                if (vulnRow == null)
                {
                    Console.WriteLine($"  [!] Строка 'Уязвимое ПО' не найдена");
                    return new List<VulnerabilityInfo>
            {
                new VulnerabilityInfo
                {
                    BduId = bduId,
                    Url = url,
                    ResultType = ParseResultType.TableNotFound,
                    RenderError = "Строка 'Уязвимое ПО' не найдена"
                }
            };
                }

                // ШАГ 3: Находим вложенную таблицу
                var softwareTable = vulnRow.SelectSingleNode(".//table[contains(@class, 'table')]");

                if (softwareTable == null)
                {
                    Console.WriteLine($"  [!] Вложенная таблица с ПО не найдена");
                    return new List<VulnerabilityInfo>
            {
                new VulnerabilityInfo
                {
                    BduId = bduId,
                    Url = url,
                    ResultType = ParseResultType.TableNotFound,
                    RenderError = "Вложенная таблица с ПО не найдена"
                }
            };
                }

                // ШАГ 4: Находим строки
                var innerRows = softwareTable.SelectNodes(".//tbody//tr")
                                ?? softwareTable.SelectNodes(".//tr");

                if (innerRows == null || innerRows.Count == 0)
                {
                    Console.WriteLine($"  [!] Строки в таблице не найдены");
                    return new List<VulnerabilityInfo>
            {
                new VulnerabilityInfo
                {
                    BduId = bduId,
                    Url = url,
                    ResultType = ParseResultType.TableNotFound,
                    RenderError = "Строки в таблице не найдены"
                }
            };
                }

                Console.WriteLine($"  [OK] Найдено {innerRows.Count} строк с ПО");

                // ШАГ 5: Обрабатываем каждую строку
                bool anyMatch = false;
                foreach (var row in innerRows)
                {
                    var cells = row.SelectNodes(".//td");
                    if (cells == null || cells.Count < 3) continue;

                    string vendor = cells[0].InnerText.Trim();
                    string softwareName = cells[1].InnerText.Trim();
                    string version = cells[2].InnerText.Trim();

                    Console.WriteLine($"  [DEBUG] Строка: '{vendor}' | '{softwareName}' | '{version}'");

                    if (!string.IsNullOrEmpty(softwareName) &&
                        softwareName.IndexOf(searchName, StringComparison.OrdinalIgnoreCase) >= 0)
                    {
                        Console.WriteLine($"  [OK] Найдено совпадение: '{softwareName}' (версия: '{version}')");
                        anyMatch = true;

                        results.Add(new VulnerabilityInfo
                        {
                            BduId = bduId,
                            Url = url,
                            SoftwareName = softwareName,
                            SoftwareVersion = version,
                            OtherIds = otherIdsString,
                            ResultType = ParseResultType.Success
                        });
                    }
                }

                // === НОВОЕ: Если таблица есть, но совпадений нет ===
                if (!anyMatch)
                {
                    Console.WriteLine($"  [!] В таблице не найдено ПО с именем '{searchName}'");
                    return new List<VulnerabilityInfo>
            {
                new VulnerabilityInfo
                {
                    BduId = bduId,
                    Url = url,
                    SoftwareName = "",
                    SoftwareVersion = "",
                    ResultType = ParseResultType.NotFoundInTable,
                    RenderError = $"ПО '{searchName}' не обнаружено в таблице Уязвимое ПО"
                }
            };
                }
            }
            catch (WebDriverTimeoutException)
            {
                Console.WriteLine($"  [!] ТАЙМАУТ: Страница {url} не отрендерилась");
                return new List<VulnerabilityInfo>
        {
            new VulnerabilityInfo
            {
                BduId = bduId,
                Url = url,
                ResultType = ParseResultType.Error,
                RenderError = "Таймаут рендеринга (Vue.js)"
            }
        };
            }
            catch (Exception ex)
            {
                Console.WriteLine($"  [!] ОШИБКА: {url} — {ex.Message}");
                return new List<VulnerabilityInfo>
        {
            new VulnerabilityInfo
            {
                BduId = bduId,
                Url = url,
                ResultType = ParseResultType.Error,
                RenderError = $"Ошибка: {ex.Message}"
            }
        };
            }

            return results;
        }

        private void RestartDriverIfNeeded()
        {
            _vulnCount++;
            if (_vulnCount % RestartAfterVulns == 0)
            {
                Console.WriteLine($"  [RESTART] Перезапуск браузера после {_vulnCount} уязвимостей...");
                try
                {
                    _driver.Quit();
                }
                catch { }

                // Создаем новый драйвер (код из конструктора)
                var options = new ChromeOptions();
                options.AddArgument("--headless");
                options.AddArgument("--disable-gpu");
                options.AddArgument("--no-sandbox");
                options.AddArgument("--disable-dev-shm-usage");
                options.AddArgument($"user-agent={UserAgent}");
                options.AddExcludedArgument("enable-automation");
                options.AddAdditionalOption("useAutomationExtension", false);

                // Нужно сделать поле _driver не readonly, если оно таким является, 
                // или использовать рефлексию. Проще всего убрать readonly у поля IWebDriver _driver;
                _driver = new ChromeDriver(options);
                _driver.Manage().Timeouts().ImplicitWait = TimeSpan.FromSeconds(5);

                System.Threading.Thread.Sleep(2000);
            }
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

            // 1. Если есть ":", удаляем всё до ":" включительно (epoch)
            int colonIndex = version.IndexOf(':');
            if (colonIndex >= 0)
            {
                version = version.Substring(colonIndex + 1);
            }

            // 2. Если есть "-", "+" или "~", удаляем всё начиная с первого такого символа
            int cutIndex = -1;
            foreach (char c in new[] { '-', '+', '~' })
            {
                int idx = version.IndexOf(c);
                if (idx >= 0 && (cutIndex < 0 || idx < cutIndex))
                {
                    cutIndex = idx;
                }
            }
            if (cutIndex >= 0)
            {
                version = version.Substring(0, cutIndex);
            }

            // 3. Убираем префиксы типа "v", "V", "ver", "version"
            version = Regex.Replace(version, @"^[vV](?:er)?s?ion?\s*", "", RegexOptions.IgnoreCase);

            // 4. Оставляем только числовую часть в начале
            var match = Regex.Match(version, @"^(\d+(?:\.\d+)*(?:\.\d+)*)");
            if (match.Success)
            {
                return match.Groups[1].Value;
            }

            return version.Trim();
        }

        private bool CheckVersionAgainstRange(string version, string range)
        {
            if (string.IsNullOrEmpty(range)) return false;

            range = range.Trim();

            // Формат: "от X до Y включительно"
            // Расширили класс символов: добавили + и ~
            var rangeMatch = Regex.Match(range, @"от\s+([\w\.\-+~]+)\s+до\s+([\w\.\-+~]+)\s*(включительно)?");
            if (rangeMatch.Success)
            {
                string fromVersion = CleanVersion(rangeMatch.Groups[1].Value);
                string toVersion = CleanVersion(rangeMatch.Groups[2].Value);
                bool inclusive = rangeMatch.Groups[3].Success;

                var v = ParseVersion(CleanVersion(version));
                var from = ParseVersion(fromVersion);
                var to = ParseVersion(toVersion);

                if (v == null || from == null || to == null) return false;

                int cmpFrom = CompareVersions(v, from);
                int cmpTo = CompareVersions(v, to);

                return cmpFrom >= 0 && (inclusive ? cmpTo <= 0 : cmpTo < 0);
            }

            // Формат: "до X"
            var toMatch = Regex.Match(range, @"до\s+([\w\.\-+~]+)");
            if (toMatch.Success)
            {
                string toVersion = CleanVersion(toMatch.Groups[1].Value);
                var v = ParseVersion(CleanVersion(version));
                var to = ParseVersion(toVersion);

                if (v == null || to == null) return false;

                return CompareVersions(v, to) < 0;
            }

            // Формат: "от X"
            var fromMatch = Regex.Match(range, @"от\s+([\w\.\-+~]+)");
            if (fromMatch.Success)
            {
                string fromVersion = CleanVersion(fromMatch.Groups[1].Value);
                var v = ParseVersion(CleanVersion(version));
                var from = ParseVersion(fromVersion);

                if (v == null || from == null) return false;

                return CompareVersions(v, from) >= 0;
            }

            // Формат: конкретная версия "X.Y.Z"
            var exactMatch = Regex.Match(range, @"^([\w\.\-+~]+)$");
            if (exactMatch.Success)
            {
                string exactVersion = CleanVersion(exactMatch.Groups[1].Value);
                var v = ParseVersion(CleanVersion(version));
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